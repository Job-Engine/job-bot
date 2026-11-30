import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import type { Auth } from "@rakazo/auth";
import type { PrismaClient } from "@rakazo/db";
import { bootstrapUserSpace } from "@rakazo/db";
import { bestEffort, getLogger } from "@rakazo/logging";
import type { Hono } from "hono";
import { requestClientIp } from "../http/client-ip.js";

const ISSUER = "job-bridge";
const AUDIENCE = "job-bot-sso";
const MAX_TOKEN_LIFETIME_SECONDS = 180;
const SESSION_MAX_AGE_SECONDS = 7 * 24 * 60 * 60;
const BRIDGE_SESSION_MAX_AGE_SECONDS = 30 * 60;
export const JOB_BRIDGE_SESSION_TOKEN_PREFIX = "jb_";
const JTI_VERIFICATION_IDENTIFIER = `jobbridge-sso-jti:${ISSUER}`;
const JTI_RETENTION_SKEW_MS = 60_000;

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

function isUniqueConstraintError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: unknown }).code === "P2002"
  );
}

/**
 * Atomically records `(issuer, jti)` in the shared Postgres `verification` table
 * so single-use replay protection holds across restarts and multiple replicas.
 */
async function consumeJtiAtomically(
  prisma: PrismaClient,
  claims: VerifiedJobBridgeSsoClaims,
): Promise<boolean> {
  const expiresAt = new Date(claims.exp * 1000 + JTI_RETENTION_SKEW_MS);
  try {
    await prisma.verification.create({
      data: {
        id: `${JTI_VERIFICATION_IDENTIFIER}:${claims.jti}`,
        identifier: JTI_VERIFICATION_IDENTIFIER,
        value: claims.sub,
        expiresAt,
      },
    });
  } catch (error) {
    if (isUniqueConstraintError(error)) return false;
    throw error;
  }

  // Opportunistic cleanup of expired JTI rows; never blocks or fails sign-in.
  void bestEffort(
    "clean up expired Job Bridge SSO replay markers",
    prisma.verification.deleteMany({
      where: {
        identifier: JTI_VERIFICATION_IDENTIFIER,
        expiresAt: { lt: new Date() },
      },
    }),
  );

  return true;
}

export interface JobBridgeSsoRouteDeps {
  prisma: PrismaClient;
  auth: Auth;
  authSecret: string;
  authUrl: string;
  ssoSecret: string;
  embedCookies: boolean;
}

type SsoExchangeResult =
  | {
      ok: true;
      signedToken: string;
      userId: string;
      spaceId: string;
      expiresAt: Date;
    }
  | { ok: false; status: 401 | 403; message: string };

async function exchangeJobBridgeSsoToken(
  deps: JobBridgeSsoRouteDeps,
  token: string,
  ipAddress: string | null,
  userAgent: string | null,
  sessionMaxAgeSeconds = SESSION_MAX_AGE_SECONDS,
): Promise<SsoExchangeResult> {
  const claims = verifyJobBridgeSsoToken(token, deps.ssoSecret);
  if (!claims) {
    return { ok: false, status: 401, message: "Invalid or expired Job Bridge sign-in token" };
  }

  const consumed = await consumeJtiAtomically(deps.prisma, claims);
  if (!consumed) {
    return { ok: false, status: 401, message: "Invalid or expired Job Bridge sign-in token" };
  }

  const scimMatches = await deps.prisma.scimUser.findMany({
    where: { externalId: claims.sub },
    select: { id: true, userId: true, active: true },
    take: 2,
  });

  if (scimMatches.length !== 1) {
    getLogger().warn("jobbridge.sso.scim_identity_mismatch", {
      "jobbridge.sub": claims.sub,
      "scim.matches": scimMatches.length,
    });
    return { ok: false, status: 403, message: "Account is not provisioned for Job Bot" };
  }

  const scimRecord = scimMatches[0]!;
  if (!scimRecord.active) {
    getLogger().warn("jobbridge.sso.scim_inactive_blocked", {
      "user.id": scimRecord.userId,
    });
    return { ok: false, status: 403, message: "Account is deactivated" };
  }

  const isBridgeSession = sessionMaxAgeSeconds === BRIDGE_SESSION_MAX_AGE_SECONDS;
  const rawToken = `${isBridgeSession ? JOB_BRIDGE_SESSION_TOKEN_PREFIX : ""}${randomBytes(32).toString("base64url")}`;
  const expiresAt = new Date(Date.now() + sessionMaxAgeSeconds * 1000);

  // Ensure the user's personal Space exists before the locked session transaction.
  // Reuse an existing owned default Space first so pre-existing users keep their exact Space id.
  const precheckUser = await deps.prisma.user.findUnique({
    where: { id: scimRecord.userId },
    select: { id: true, deactivatedAt: true },
  });
  if (!precheckUser || precheckUser.deactivatedAt) {
    getLogger().warn("jobbridge.sso.deactivated_user_blocked", {
      "user.id": scimRecord.userId,
    });
    return { ok: false, status: 403, message: "Account is deactivated" };
  }
  const existingPersonalSpace = await deps.prisma.spaceMember.findFirst({
    where: {
      userId: precheckUser.id,
      role: "owner",
      space: { isDefault: true, deletingAt: null },
    },
    orderBy: [{ createdAt: "asc" }, { id: "asc" }],
    select: { spaceId: true },
  });
  const spaceId = existingPersonalSpace
    ? existingPersonalSpace.spaceId
    : (await bootstrapUserSpace(deps.prisma, precheckUser)).spaceId;

  // Verify the resolved personal Space has no other members (guards against legacy shared orgs).
  const otherMemberCount = await deps.prisma.spaceMember.count({
    where: { spaceId, userId: { not: precheckUser.id } },
  });
  if (otherMemberCount > 0) {
    getLogger().warn("jobbridge.sso.shared_personal_space_blocked", {
      "user.id": precheckUser.id,
      "space.id": spaceId,
      "space.other_members": otherMemberCount,
    });
    return {
      ok: false,
      status: 403,
      message: "Personal workspace must be single-member only",
    };
  }

  // Lock the user row and re-verify both SCIM active status and `deactivatedAt` in the
  // exact same transaction as session insertion, preventing a concurrent deactivation race.
  const sessionCreated = await deps.prisma.$transaction(async (tx) => {
    const lockedUsers = await tx.$queryRaw<
      Array<{ id: string; emailVerified: boolean; name: string; deactivatedAt: Date | null }>
    >`SELECT "id", "emailVerified", "name", "deactivatedAt" FROM "user" WHERE "id" = ${scimRecord.userId} FOR UPDATE`;
    const lockedUser = lockedUsers[0];
    if (!lockedUser || lockedUser.deactivatedAt) {
      return false;
    }

    const freshScim = await tx.scimUser.findUnique({
      where: { id: scimRecord.id },
      select: { active: true, userId: true },
    });
    if (!freshScim?.active || freshScim.userId !== lockedUser.id) {
      return false;
    }

    if (!lockedUser.emailVerified || !lockedUser.name) {
      await tx.user.update({
        where: { id: lockedUser.id },
        data: {
          emailVerified: true,
          ...(lockedUser.name ? {} : { name: claims.name }),
        },
      });
    }

    await tx.session.create({
      data: {
        id: randomUUID(),
        token: rawToken,
        userId: lockedUser.id,
        expiresAt,
        ipAddress,
        userAgent,
      },
    });
    return true;
  });

  if (!sessionCreated) {
    getLogger().warn("jobbridge.sso.deactivated_during_exchange", {
      "user.id": scimRecord.userId,
    });
    return { ok: false, status: 403, message: "Account is deactivated" };
  }

  const signature = createHmac("sha256", deps.authSecret).update(rawToken).digest("base64");
  return {
    ok: true,
    signedToken: `${rawToken}.${signature}`,
    userId: scimRecord.userId,
    spaceId,
    expiresAt,
  };
}

/**
 * Signed single-use SSO launch exchange for Job Bridge (`/api/auth/jobbridge-sso` and
 * `/api/auth/jobbridge-session`). Only mounted when `JOB_BRIDGE_SSO_SECRET` is configured.
 * Runs under `SYSTEM_CONTEXT_PATHS` (`/api/auth/*`) so Prisma operates with system RLS bypass.
 *
 * Identity binding: resolves strictly through a unique active `ScimUser` record whose
 * `externalId` matches the signed Job Bridge user UUID (`claims.sub`) — never by email —
 * and checks active status + inserts the session inside a single locked transaction so
 * concurrent SCIM deactivation cannot race with session creation.
 */
export function mountJobBridgeSsoRoute(app: Hono, deps: JobBridgeSsoRouteDeps) {
  app.get("/api/auth/jobbridge-sso", async (c) => {
    c.header("cache-control", "no-store");
    c.header("referrer-policy", "no-referrer");

    const token = c.req.query("token") ?? "";
    const result = await exchangeJobBridgeSsoToken(
      deps,
      token,
      requestClientIp(c) ?? null,
      c.req.header("user-agent") ?? null,
      SESSION_MAX_AGE_SECONDS,
    );
    if (!result.ok) {
      return c.text(result.message, result.status);
    }

    const signedCookieValue = encodeURIComponent(result.signedToken);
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

    // Always redirect to root — avoids open redirect vectors from untrusted query parameters.
    return c.redirect("/", 302);
  });

  app.post("/api/auth/jobbridge-session", async (c) => {
    c.header("cache-control", "no-store");
    c.header("referrer-policy", "no-referrer");

    let token = "";
    const authHeader = c.req.header("authorization") ?? "";
    if (authHeader.startsWith("Bearer ")) {
      token = authHeader.slice("Bearer ".length).trim();
    } else {
      try {
        const body = (await c.req.json()) as { token?: unknown };
        if (typeof body?.token === "string") {
          token = body.token;
        }
      } catch {
        return c.json({ error: "Invalid request body" }, 400);
      }
    }

    const result = await exchangeJobBridgeSsoToken(
      deps,
      token,
      requestClientIp(c) ?? null,
      c.req.header("user-agent") ?? null,
      BRIDGE_SESSION_MAX_AGE_SECONDS,
    );
    if (!result.ok) {
      return c.json({ error: result.message }, result.status);
    }

    return c.json({
      token: result.signedToken,
      userId: result.userId,
      spaceId: result.spaceId,
      expiresAt: result.expiresAt.toISOString(),
    });
  });
}
