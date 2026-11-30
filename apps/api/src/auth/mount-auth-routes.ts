import type { Auth } from "@rakazo/auth";
import { isBlockedAuthPath } from "@rakazo/auth";
import type { PrismaClient } from "@rakazo/db";
import type { Hono } from "hono";
import type { AppEnv } from "../env.js";
import { requestClientIp, withClientIp } from "../http/client-ip.js";
import { emptyAuthBodyAsJson, withAuthLibraryFailures } from "./auth-library-failures.js";
import { mountJobBridgeSsoRoute } from "./jobbridge-sso-route.js";
import { isJobBridgeBridgeBearer } from "./request-session.js";
import { createAuthResponseAudit } from "./security-audit.js";

export interface AuthRoutesDeps {
  prisma: PrismaClient;
  auth: Auth;
  env: Pick<AppEnv, "authSecret" | "authUrl" | "jobBridgeSsoSecret" | "embedCookies">;
}

/** Mounts the optional Job Bridge SSO exchange route ahead of the Better Auth catch-all handler. */
export function mountAuthRoutes(app: Hono, { prisma, auth, env }: AuthRoutesDeps): void {
  const auditAuthResponse = createAuthResponseAudit();
  if (env.jobBridgeSsoSecret) {
    mountJobBridgeSsoRoute(app, {
      prisma,
      auth,
      authSecret: env.authSecret,
      authUrl: env.authUrl,
      ssoSecret: env.jobBridgeSsoSecret,
      embedCookies: env.embedCookies,
    });
  }
  app.on(["GET", "POST"], "/api/auth/*", async (c) => {
    const path = new URL(c.req.url).pathname.replace("/api/auth", "");
    if (isBlockedAuthPath(path)) {
      return c.json({ error: "Not available in version 1" }, 404);
    }
    const ip = requestClientIp(c);
    let rawRequest = c.req.raw;
    if (path === "/get-session" && isJobBridgeBridgeBearer(rawRequest)) {
      const url = new URL(rawRequest.url);
      url.searchParams.set("disableRefresh", "true");
      rawRequest = new Request(url, rawRequest);
    }
    const response = await withAuthLibraryFailures(() =>
      auth.handler(withClientIp(emptyAuthBodyAsJson(rawRequest), ip)),
    );
    await auditAuthResponse(path, ip, response);
    return response;
  });
}
