import { createRouterClient } from "@orpc/server";
import type { Actor } from "@rakazo/contracts";
import { describe, expect, it } from "vitest";
import type { RouterDeps } from "../router.js";
import { createRouter } from "../router.js";

const actor: Actor = {
  spaceId: "space-personal-1",
  userId: "user-1",
  email: "pierce@gojobengine.com",
  isDeploymentOwner: false,
};

function makeClient(jobBridgeSsoEnabled: boolean) {
  const router = createRouter({
    prisma: {},
    env: {
      webOrigin: "https://job-bot.example.test",
      defaultProvider: "anthropic",
      defaultModel: "claude-sonnet-5-5",
      jobBridgeSsoEnabled,
    },
    dataDir: "/tmp/jobbridge-isolation-test",
  } as unknown as RouterDeps);
  return createRouterClient(router, { context: { actor } });
}

describe("Job Bridge single-member personal Space isolation", () => {
  it("blocks adding Space members and creating/accepting Space or Organization invites", async () => {
    const client = makeClient(true);

    await expect(
      client.spaces.members.add({ spaceId: "space-personal-1", userId: "user-2" }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });

    await expect(
      client.spaces.invites.create({ spaceId: "space-personal-1" }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });

    await expect(client.spaces.invites.preview({ token: "invite-token-1" })).rejects.toMatchObject({
      code: "FORBIDDEN",
    });

    await expect(client.spaces.invites.accept({ token: "invite-token-1" })).rejects.toMatchObject({
      code: "FORBIDDEN",
    });

    await expect(
      client.organizations.invitations.create({
        organizationId: "org-1",
        email: "other@gojobengine.com",
      }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });

    await expect(
      client.organizations.invitations.preview({ invitationId: "inv-1" }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });

    await expect(
      client.organizations.invitations.accept({ invitationId: "inv-1" }),
    ).rejects.toMatchObject({ code: "FORBIDDEN" });
  });
});
