import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { verifyJobBridgeSsoToken } from "./jobbridge-sso-route.js";

const SECRET = "test-jobbridge-sso-secret-with-at-least-32-chars";

function signToken(payload: Record<string, unknown>, secret = SECRET, alg = "HS256"): string {
  const header = Buffer.from(JSON.stringify({ alg, typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = createHmac("sha256", secret).update(`${header}.${body}`).digest("base64url");
  return `${header}.${body}.${sig}`;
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
