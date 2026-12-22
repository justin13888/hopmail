import { cleanup, fireEvent, render, screen, waitFor } from "@solidjs/testing-library";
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

// A fake relay holding the two aliases; `refuse` makes the next update fail.
const relay = vi.hoisted(() => ({
  states: {} as Record<string, string>,
  refuse: false,
  updates: 0,
}));

vi.mock("./api", async (original) => {
  const real = await original<typeof import("./api")>();
  return {
    ...real,
    listAliases: async (account: string) =>
      (account === "ann" ? [alias("hers", 1, 0)] : [alias("busy", 42, 3), alias("idle", 7, 0)]).map(
        (a) => ({
          ...a,
          state: (relay.states[a.id] ?? a.state) as MaskedEmail["state"],
        }),
      ),
    updateAlias: async (_account: string, id: string, patch: { state: string }) => {
      relay.updates += 1;
      if (relay.refuse) throw new Error("refused");
      relay.states[id] = patch.state;
    },
  };
});

// Shown while the account key is locked; it reads the key from the relay, which isn't here.
vi.mock("./Account", () => ({ Unlock: () => null }));

afterEach(() => {
  cleanup();
  relay.states = {};
  relay.refuse = false;
  relay.updates = 0;
});

const me = {
  name: "user",
  admin: false,
  hasAccountKey: true,
  accountId: "a1",
  delegates: [] as string[],
  delegated: [],
} as unknown as Me;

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

/** The State cell of the row whose address is `id@example.test`. */
function state(id: string) {
  const row = screen.getByText(`${id}@example.test`).closest("tr");
  return row?.querySelectorAll("td")[1]?.textContent ?? "";
}

/** Picks `to` in the row's "Change state" select. */
function change(id: string, to: string) {
  const row = screen.getByText(`${id}@example.test`).closest("tr");
  const select = row?.querySelector("select") as HTMLSelectElement;
  select.value = to;
  fireEvent.change(select);
}

describe("changing an alias's state", () => {
  it("keeps the server's new state", async () => {
    render(() => <Aliases me={me} />);
    await screen.findByText("busy@example.test");
    change("busy", "paused");
    await waitFor(() => expect(relay.updates).toBe(1));
    // Past the action: the optimistic guess has reverted, so what shows is the refreshed list.
    await new Promise((r) => setTimeout(r, 50));
    expect(state("busy")).toBe("paused");
  });

  it("reverts and says why when the server refuses", async () => {
    relay.refuse = true;
    render(() => <Aliases me={me} />);
    await screen.findByText("busy@example.test");
    change("busy", "paused");
    await screen.findByText("refused");
    expect(state("busy")).toBe("enabled");
  });
});

describe("a delegate", () => {
  const ann = { accountId: "ann", name: "Ann", hasAccountKey: true, chosenAliasLimit: 10 };

  it("switches to the other person's aliases, and says whose they are", async () => {
    render(() => <Aliases me={{ ...me, delegated: [ann] }} />);
    await screen.findByText("busy@example.test");
    fireEvent.change(screen.getByLabelText("Whose aliases"), { target: { value: "ann" } });
    await screen.findByText("hers@example.test");
    expect(screen.queryByText("busy@example.test")).toBeNull();
    expect(screen.getByText((t) => t.includes("managing"))).toBeTruthy();
  });

  it("is named to the owner", async () => {
    render(() => <Aliases me={{ ...me, delegates: ["Bob"] }} />);
    expect(await screen.findByText((t) => t.startsWith("Bob can also manage"))).toBeTruthy();
  });

  it("sees no switch without a delegation", async () => {
    render(() => <Aliases me={me} />);
    await screen.findByText("busy@example.test");
    expect(screen.queryByLabelText("Whose aliases")).toBeNull();
  });
});
