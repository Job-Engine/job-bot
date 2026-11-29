import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import type { Auth } from "@rakazo/auth";
import type { PrismaClient } from "@rakazo/db";
import { bootstrapUserSpace } from "@rakazo/db";
import { getLogger } from "@rakazo/logging";
import type { Hono } from "hono";
import { requestClientIp } from "../http/client-ip.js";

const ISSUER = "job-bridge";
const AUDIENCE = "job-bot-sso";
const MAX_TOKEN_LIFETIME_SECONDS = 180;
const SESSION_MAX_AGE_SECONDS = 7 * 24 * 60 * 60;
const MAX_USED_JTI_ENTRIES = 10_000;

interface JobBridgeSsoPayload {
  iss?: unknown;
  aud?: unknown;
  sub?: unknown;
  email?: unknown;
  name?: unknown;
  iat?: unknown;
  exp?: unknown;
  jti?: unknown;
}

export interface VerifiedJobBridgeSsoClaims {
  sub: string;
  email: string;
  name: string;
  jti: string;
  exp: number;
}

function decodeBase64Url(segment: string): Buffer | null {
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(segment)) return null;
    return Buffer.from(segment, "base64url");
  } catch {
    return null;
  }
}

export function verifyJobBridgeSsoToken(
  token: string,
  secret: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): VerifiedJobBridgeSsoClaims | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [encodedHeader, encodedPayload, encodedSignature] = parts as [string, string, string];
  const headerBytes = decodeBase64Url(encodedHeader);
  const payloadBytes = decodeBase64Url(encodedPayload);
  const sigBytes = decodeBase64Url(encodedSignature);
  if (!headerBytes || !payloadBytes || !sigBytes) return null;

  const expectedSig = createHmac("sha256", secret)
    .update(`${encodedHeader}.${encodedPayload}`)
    .digest();
  if (sigBytes.length !== expectedSig.length || !timingSafeEqual(sigBytes, expectedSig)) {
    return null;
  }

  let header: { alg?: unknown };
  let payload: JobBridgeSsoPayload;
  try {
    header = JSON.parse(headerBytes.toString("utf8")) as { alg?: unknown };
    payload = JSON.parse(payloadBytes.toString("utf8")) as JobBridgeSsoPayload;
  } catch {
    return null;
  }

  if (header.alg !== "HS256") return null;
  if (payload.iss !== ISSUER || payload.aud !== AUDIENCE) return null;
  if (typeof payload.sub !== "string" || payload.sub.trim().length === 0) return null;
  if (typeof payload.email !== "string") return null;
  const email = payload.email.trim().toLowerCase();
  if (!email.includes("@") || email.length > 254) return null;
  if (typeof payload.jti !== "string" || payload.jti.trim().length < 8) return null;
  if (typeof payload.iat !== "number" || typeof payload.exp !== "number") return null;
  if (payload.exp <= nowSeconds) return null;
  if (payload.exp - payload.iat > MAX_TOKEN_LIFETIME_SECONDS) return null;
  if (payload.iat > nowSeconds + 30) return null;

  const rawName = typeof payload.name === "string" ? payload.name.trim() : "";
  const name = rawName || email.split("@")[0] || "User";

  return {
    sub: payload.sub.trim(),
    email,
    name,
    jti: payload.jti.trim(),
    exp: payload.exp,
  };
}

function safeNextPath(nextParam: string | undefined): string {
  if (!nextParam) return "/";
  const trimmed = nextParam.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//")) return "/";
  return trimmed;
}

export interface JobBridgeSsoRouteDeps {
  prisma: PrismaClient;
  auth: Auth;
  authSecret: string;
  authUrl: string;
  ssoSecret: string;
  embedCookies: boolean;
}

/**
 * Signed single-use SSO launch exchange for Job Bridge (`/api/auth/jobbridge-sso`).
 * Only mounted when `JOB_BRIDGE_SSO_SECRET` is configured.
 * Runs under `SYSTEM_CONTEXT_PATHS` (`/api/auth/*`) so Prisma operates with system RLS bypass.
 */
export function mountJobBridgeSsoRoute(app: Hono, deps: JobBridgeSsoRouteDeps) {
  const usedJtis = new Map<string, number>();

  function consumeJti(jti: string, expSeconds: number): boolean {
    const nowMs = Date.now();
    for (const [seenJti, expiresAtMs] of usedJtis) {
      if (expiresAtMs <= nowMs) usedJtis.delete(seenJti);
    }
    if (usedJtis.has(jti)) return false;
    if (usedJtis.size >= MAX_USED_JTI_ENTRIES) {
      const oldest = usedJtis.keys().next().value;
      if (oldest) usedJtis.delete(oldest);
    }
    usedJtis.set(jti, expSeconds * 1000 + 60_000);
    return true;
  }

  app.get("/api/auth/jobbridge-sso", async (c) => {
    c.header("cache-control", "no-store");
    c.header("referrer-policy", "no-referrer");

    const token = c.req.query("token") ?? "";
    const claims = verifyJobBridgeSsoToken(token, deps.ssoSecret);
    if (!claims || !consumeJti(claims.jti, claims.exp)) {
      return c.text("Invalid or expired Job Bridge sign-in token", 401);
    }

    const existing = await deps.prisma.user.findUnique({
      where: { email: claims.email },
    });

    if (existing?.deactivatedAt) {
      getLogger().warn("jobbridge.sso.deactivated_user_blocked", { "user.id": existing.id });
      return c.text("Account is deactivated", 403);
    }

    const user = existing
      ? existing.emailVerified
        ? existing
        : await deps.prisma.user.update({
            where: { id: existing.id },
            data: { emailVerified: true, ...(existing.name ? {} : { name: claims.name }) },
          })
      : await deps.prisma.user.create({
          data: {
            id: randomUUID(),
            email: claims.email,
            name: claims.name,
            emailVerified: true,
          },
        });

    await bootstrapUserSpace(deps.prisma, user);

    const rawToken = randomBytes(32).toString("base64url");
    const expiresAt = new Date(Date.now() + SESSION_MAX_AGE_SECONDS * 1000);
    await deps.prisma.session.create({
      data: {
        id: randomUUID(),
        token: rawToken,
        userId: user.id,
        expiresAt,
        ipAddress: requestClientIp(c) ?? null,
        userAgent: c.req.header("user-agent") ?? null,
      },
    });

    const signature = createHmac("sha256", deps.authSecret).update(rawToken).digest("base64");
    const signedCookieValue = encodeURIComponent(`${rawToken}.${signature}`);
    const authCtx = await deps.auth.$context;
    const cookieName = authCtx.authCookies.sessionToken.name;
    const isHttps = deps.authUrl.startsWith("https://");

    const cookieParts = [
      `${cookieName}=${signedCookieValue}`,
      "Path=/",
      "HttpOnly",
      `Max-Age=${SESSION_MAX_AGE_SECONDS}`,
    ];
    if (deps.embedCookies && isHttps) {
      cookieParts.push("Secure", "SameSite=None", "Partitioned");
    } else {
      if (isHttps) cookieParts.push("Secure");
      cookieParts.push("SameSite=Lax");
    }
    c.header("set-cookie", cookieParts.join("; "), { append: true });

    const nextPath = safeNextPath(c.req.query("next"));
    return c.redirect(nextPath, 302);
  });
}
