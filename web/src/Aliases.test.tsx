import { cleanup, render, screen } from "@solidjs/testing-library";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Aliases } from "./Aliases";
import type { MaskedEmail, Me } from "./api";

const SINCE = "2026-01-02T03:04:05Z";

const alias = (id: string, messageCount: number, pendingCount: number): MaskedEmail => ({
  id,
  email: `${id}@example.test`,
  sealedEmail: null,
  state: "enabled",
  createdAt: SINCE,
  createdBy: "user",
  chosen: false,
  lastMessageAt: null,
  class: "default",
  messageCount,
  pendingCount,
  pendingSince: SINCE,
  expiresAt: null,
  maxMessages: null,
  rate: null,
});

vi.mock("./api", async (original) => {
  const real = await original<typeof import("./api")>();
  return {
    ...real,
    listAliases: async () => [alias("busy", 42, 3), alias("idle", 7, 0)],
  };
});

// Shown while the account key is locked; it reads the key from the relay, which isn't here.
vi.mock("./Account", () => ({ Unlock: () => null }));

afterEach(cleanup);

const me = { name: "user", admin: false, hasAccountKey: true, accountId: "a1" } as Me;

/** The Messages cell of the row whose address is `id@example.test`. */
async function messages(id: string) {
  const row = (await screen.findByText(`${id}@example.test`)).closest("tr");
  return row?.querySelectorAll("td")[2]?.textContent ?? "";
}

describe("the Messages column", () => {
  it("shows pending messages in parentheses, and hides them at 0", async () => {
    render(() => <Aliases me={me} />);
    expect(await messages("busy")).toBe("42 (3)");
    expect(await messages("idle")).toBe("7");
  });

  it("says when the relay started counting pending messages", async () => {
    render(() => <Aliases me={me} />);
    await screen.findByText("busy@example.test");
    const since = `since online at ${new Date(SINCE).toLocaleString()}`;
    expect(screen.getByRole("columnheader", { name: "Messages" }).title).toContain(since);
    expect(screen.getByText((t) => t.includes(since))).toBeTruthy();
  });
});
