import { createHmac } from "node:crypto";
import type { Auth } from "@rakazo/auth";
import type { PrismaClient } from "@rakazo/db";
import { Hono } from "hono";
import { describe, expect, it, vi } from "vitest";
import type { JobBridgeSsoRouteDeps } from "./jobbridge-sso-route.js";
import {
  JOB_BRIDGE_SESSION_TOKEN_PREFIX,
  mountJobBridgeSsoRoute,
  verifyJobBridgeSsoToken,
} from "./jobbridge-sso-route.js";
import { mountAuthRoutes } from "./mount-auth-routes.js";
import { requestSessions } from "./request-session.js";

const SECRET = "test-jobbridge-sso-secret-with-at-least-32-chars";
const AUTH_SECRET = "test-better-auth-secret-with-at-least-32-chars";

function signToken(payload: Record<string, unknown>, secret = SECRET, alg = "HS256"): string {
  const header = Buffer.from(JSON.stringify({ alg, typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = createHmac("sha256", secret).update(`${header}.${body}`).digest("base64url");
  return `${header}.${body}.${sig}`;
}

function makeValidToken(overrides: Record<string, unknown> = {}): string {
  const now = Math.floor(Date.now() / 1000);
  return signToken({
    iss: "job-bridge",
    aud: "job-bot-sso",
    sub: "jb-user-1",
    email: "pierce@gojobengine.com",
    name: "Pierce",
    jti: `jti-${Math.random().toString(36).slice(2, 14)}`,
    iat: now,
    exp: now + 60,
    ...overrides,
  });
}

function makeRouteFixture(options?: {
  scimActive?: boolean;
  scimCount?: number;
  deactivated?: boolean;
  existingSpaceId?: string | null;
  otherSpaceMemberCount?: number;
}) {
  const seenJtis = new Set<string>();
  const createdSessions: Array<{ token: string; userId: string; expiresAt: Date }> = [];
  const scimActive = options?.scimActive ?? true;
  const scimCount = options?.scimCount ?? 1;
  const deactivatedAt = options?.deactivated ? new Date() : null;
  const existingSpaceId = options?.existingSpaceId ?? "space-personal-1";
  const otherSpaceMemberCount = options?.otherSpaceMemberCount ?? 0;

  const prisma = {
    verification: {
      create: vi.fn(async ({ data }: { data: { id: string } }) => {
        if (seenJtis.has(data.id)) {
          throw Object.assign(new Error("Unique constraint failed"), { code: "P2002" });
        }
        seenJtis.add(data.id);
        return data;
      }),
      deleteMany: vi.fn(async () => ({ count: 0 })),
    },
    scimUser: {
      findMany: vi.fn(async () =>
        Array.from({ length: scimCount }, (_, index) => ({
          id: `scim-${index + 1}`,
          userId: `rakazo-user-${index + 1}`,
          active: scimActive,
        })),
      ),
      findUnique: vi.fn(async () => ({
        active: scimActive,
        userId: "rakazo-user-1",
      })),
    },
    user: {
      findUnique: vi.fn(async () => ({
        id: "rakazo-user-1",
        deactivatedAt,
      })),
      update: vi.fn(async () => ({})),
    },
    spaceMember: {
      findFirst: vi.fn(async () => (existingSpaceId ? { spaceId: existingSpaceId } : null)),
      count: vi.fn(async () => otherSpaceMemberCount),
    },
    $transaction: vi.fn(async (cb: (tx: unknown) => Promise<boolean>) => {
      const tx = {
        $queryRaw: vi.fn(async () => [
          {
            id: "rakazo-user-1",
            emailVerified: true,
            name: "Pierce",
            deactivatedAt,
          },
        ]),
        scimUser: {
          findUnique: vi.fn(async () => ({
            active: scimActive,
            userId: "rakazo-user-1",
          })),
        },
        user: {
          update: vi.fn(async () => ({})),
        },
        session: {
          create: vi.fn(
            async ({ data }: { data: { token: string; userId: string; expiresAt: Date } }) => {
              createdSessions.push(data);
              return data;
            },
          ),
        },
      };
      return cb(tx);
    }),
  };

  const app = new Hono();
  const deps: JobBridgeSsoRouteDeps = {
    prisma: prisma as unknown as PrismaClient,
    auth: {
      $context: Promise.resolve({
        authCookies: { sessionToken: { name: "better-auth.session_token" } },
      }),
    } as unknown as Auth,
    authSecret: AUTH_SECRET,
    authUrl: "https://job-bot.example.test",
    ssoSecret: SECRET,
    embedCookies: true,
  };
  mountJobBridgeSsoRoute(app, deps);

  return { app, prisma, createdSessions };
}

describe("verifyJobBridgeSsoToken", () => {
  const now = 1_700_000_000;

  it("accepts a valid short-lived Job Bridge SSO token", () => {
    const token = signToken({
      iss: "job-bridge",
      aud: "job-bot-sso",
      sub: "user-123",
      email: "Pierce@GoJobEngine.com",
      name: "Pierce",
      jti: "jti-12345678",
      iat: now,
      exp: now + 60,
    });
    expect(verifyJobBridgeSsoToken(token, SECRET, now)).toEqual({
      sub: "user-123",
      email: "pierce@gojobengine.com",
      name: "Pierce",
      jti: "jti-12345678",
      exp: now + 60,
    });
  });

  it("rejects wrong secret, expired token, or excessive lifetime", () => {
    const wrongSig = signToken(
      {
        iss: "job-bridge",
        aud: "job-bot-sso",
        sub: "user-123",
        email: "pierce@gojobengine.com",
        jti: "jti-12345678",
        iat: now,
        exp: now + 60,
      },
      "different-secret-that-is-also-over-32-characters",
    );
    expect(verifyJobBridgeSsoToken(wrongSig, SECRET, now)).toBeNull();

    const expired = signToken({
      iss: "job-bridge",
      aud: "job-bot-sso",
      sub: "user-123",
      email: "pierce@gojobengine.com",
      jti: "jti-12345678",
      iat: now - 120,
      exp: now - 1,
    });
    expect(verifyJobBridgeSsoToken(expired, SECRET, now)).toBeNull();

    const tooLong = signToken({
      iss: "job-bridge",
      aud: "job-bot-sso",
      sub: "user-123",
      email: "pierce@gojobengine.com",
      jti: "jti-12345678",
      iat: now,
      exp: now + 600,
    });
    expect(verifyJobBridgeSsoToken(tooLong, SECRET, now)).toBeNull();
  });
});

describe("POST /api/auth/jobbridge-session", () => {
  it("exchanges a valid Bearer token for a short-lived signed session and rejects JTI replay", async () => {
    const { app, createdSessions } = makeRouteFixture();
    const token = makeValidToken({ jti: "jti-replay-test-01" });

    const first = await app.request("/api/auth/jobbridge-session", {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
    });
    expect(first.status).toBe(200);
    expect(first.headers.get("cache-control")).toBe("no-store");

    const body = (await first.json()) as {
      token: string;
      userId: string;
      spaceId: string;
      expiresAt: string;
    };
    expect(body.userId).toBe("rakazo-user-1");
    expect(body.spaceId).toBe("space-personal-1");
    expect(createdSessions).toHaveLength(1);

    const session = createdSessions[0]!;
    expect(session.token.startsWith(JOB_BRIDGE_SESSION_TOKEN_PREFIX)).toBe(true);
    const expectedSig = createHmac("sha256", AUTH_SECRET).update(session.token).digest("base64");
    expect(body.token).toBe(`${session.token}.${expectedSig}`);

    // Programmatic bridge sessions stay short-lived (~30m, not 7d).
    const ttlMs = new Date(body.expiresAt).getTime() - Date.now();
    expect(ttlMs).toBeGreaterThan(25 * 60 * 1000);
    expect(ttlMs).toBeLessThanOrEqual(31 * 60 * 1000);

    // Replaying the same JTI is rejected atomically.
    const replay = await app.request("/api/auth/jobbridge-session", {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
    });
    expect(replay.status).toBe(401);
  });

  it("accepts a JSON body token and rejects malformed JSON with 400", async () => {
    const { app } = makeRouteFixture();
    const malformed = await app.request("/api/auth/jobbridge-session", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{not-json",
    });
    expect(malformed.status).toBe(400);

    const token = makeValidToken({ jti: "jti-json-body-01" });
    const ok = await app.request("/api/auth/jobbridge-session", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token }),
    });
    expect(ok.status).toBe(200);
  });

  it("rejects inactive SCIM users and deactivated accounts with 403", async () => {
    const inactive = makeRouteFixture({ scimActive: false });
    const resInactive = await inactive.app.request("/api/auth/jobbridge-session", {
      method: "POST",
      headers: { authorization: `Bearer ${makeValidToken({ jti: "jti-inactive-01" })}` },
    });
    expect(resInactive.status).toBe(403);

    const deactivated = makeRouteFixture({ deactivated: true });
    const resDeactivated = await deactivated.app.request("/api/auth/jobbridge-session", {
      method: "POST",
      headers: { authorization: `Bearer ${makeValidToken({ jti: "jti-deact-01" })}` },
    });
    expect(resDeactivated.status).toBe(403);
  });

  it("blocks SSO exchange if the user's personal Space has another member", async () => {
    const shared = makeRouteFixture({ otherSpaceMemberCount: 1 });
    const res = await shared.app.request("/api/auth/jobbridge-session", {
      method: "POST",
      headers: { authorization: `Bearer ${makeValidToken({ jti: "jti-shared-01" })}` },
    });
    expect(res.status).toBe(403);
    expect(shared.createdSessions).toHaveLength(0);
  });
});

describe("requestSessions bearer expiry enforcement", () => {
  it("disables refresh only for Job Bridge jb_* bearer sessions (case-insensitively) and keeps renewal for mobile/desktop bearer and cookie sessions", async () => {
    const getSession = vi.fn(async () => ({
      headers: new Headers(),
      response: null,
    }));
    const { readSession } = requestSessions({
      auth: { api: { getSession } } as unknown as Auth,
      prisma: {} as unknown as PrismaClient,
    });

    await readSession(
      new Request("https://job-bot.example.test/rpc/bots/list", {
        headers: { authorization: "bearer jb_shortlived.sig" },
      }),
    );
    expect(getSession).toHaveBeenLastCalledWith(
      expect.objectContaining({ query: { disableRefresh: true } }),
    );

    // Non-bridge native mobile/desktop bearer tokens keep normal sliding renewal.
    await readSession(
      new Request("https://job-bot.example.test/rpc/bots/list", {
        headers: { authorization: "Bearer regularNativeToken.sig" },
      }),
    );
    expect(getSession).toHaveBeenLastCalledWith(
      expect.objectContaining({ query: { disableRefresh: false } }),
    );

    await readSession(
      new Request("https://job-bot.example.test/rpc/bots/list", {
        headers: { cookie: "better-auth.session_token=abc" },
      }),
    );
    expect(getSession).toHaveBeenLastCalledWith(
      expect.objectContaining({ query: { disableRefresh: false } }),
    );
  });

  it("blocks Job Bridge jb_* bearer tokens on all /api/auth/* routes while allowing non-bridge bearers", async () => {
    const handler = vi.fn(
      async () =>
        new Response(JSON.stringify({ session: null }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    const app = new Hono();
    mountAuthRoutes(app, {
      prisma: {} as unknown as PrismaClient,
      auth: { handler } as unknown as Auth,
      env: {
        authSecret: AUTH_SECRET,
        authUrl: "https://job-bot.example.test",
        jobBridgeSsoSecret: undefined,
        embedCookies: false,
      },
    });

    const getSessionRes = await app.request("/api/auth/get-session", {
      headers: { authorization: "BEARER jb_shortlived.sig" },
    });
    expect(getSessionRes.status).toBe(403);

    const listSessionsRes = await app.request("/api/auth/list-sessions", {
      headers: { authorization: "bearer jb_shortlived.sig" },
    });
    expect(listSessionsRes.status).toBe(403);
    expect(handler).not.toHaveBeenCalled();

    const mobileRes = await app.request("/api/auth/get-session", {
      headers: { authorization: "Bearer regularMobileToken.sig" },
    });
    expect(mobileRes.status).toBe(200);
    expect(handler).toHaveBeenCalledTimes(1);
  });
});
