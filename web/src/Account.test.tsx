import { cleanup, fireEvent, render, screen, waitFor } from "@solidjs/testing-library";
import { createResource, Match, Switch } from "solid-js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Account } from "./Account";
import { api, call, type Me } from "./api";
import { lock } from "./keys";

const RECOVERY = "ABCD-EFGH-JKMN-PQRS";

// A fake relay: `/api/ui/me` reports the account key once a PUT has stored it.
const server = vi.hoisted(() => ({ stored: null as unknown, meCalls: 0 }));

vi.mock("./api", async (original) => {
  const real = await original<typeof import("./api")>();
  const ok = (data: unknown) => ({ data, response: { status: 200, ok: true } as Response });
  const fake = {
    GET: async (path: string) => {
      if (path === "/api/ui/me") {
        server.meCalls += 1;
        return ok({ name: "user", admin: false, hasAccountKey: server.stored !== null });
      }
      if (path === "/api/ui/account-key") return ok(server.stored);
      throw new Error(`unexpected GET ${path}`);
    },
    PUT: async (path: string, init: { body: unknown }) => {
      if (path !== "/api/ui/account-key") throw new Error(`unexpected PUT ${path}`);
      server.stored = init.body;
      return ok(undefined);
    },
  };
  return { ...real, api: fake };
});

// Argon2id at full cost is slow and beside the point: the card only needs a recovery key.
vi.mock("./keys", async (original) => {
  const real = await original<typeof import("./keys")>();
  return {
    ...real,
    createAccountKey: async () => ({
      body: { public: "age1pub", passphrase: "{}", recovery: "{}" },
      identity: "AGE-SECRET-KEY-TEST",
      recovery: RECOVERY,
    }),
  };
});

/** Mirrors `App`: a `/api/ui/me` resource whose refetch swaps the page for "Loading…". */
function Shell(props: { expose: (refetch: () => void) => void }) {
  const [me, { refetch }] = createResource(() => call(api.GET("/api/ui/me")) as Promise<Me>);
  props.expose(() => void refetch());
  return (
    <Switch>
      <Match when={me.loading}>
        <p>Loading…</p>
      </Match>
      <Match when={me()}>{(m) => <Account me={m()} onChange={() => refetch()} />}</Match>
    </Switch>
  );
}

async function createKey() {
  let refetch = () => {};
  render(() => <Shell expose={(r) => (refetch = r)} />);
  const [pass, again] = await screen.findAllByDisplayValue("");
  fireEvent.input(pass as HTMLInputElement, { target: { value: "correct horse battery" } });
  fireEvent.input(again as HTMLInputElement, { target: { value: "correct horse battery" } });
  fireEvent.click(screen.getByRole("button", { name: "Create key" }));
  await screen.findByText(RECOVERY);
  return () => refetch();
}

beforeEach(() => {
  server.stored = null;
  server.meCalls = 0;
});

afterEach(() => {
  cleanup();
  lock();
});

describe("the recovery key card", () => {
  it("survives a /api/ui/me refetch before it's dismissed", async () => {
    const refetch = await createKey();
    const before = server.meCalls;

    refetch();
    await waitFor(() => expect(server.meCalls).toBe(before + 1));
    await waitFor(() => expect(screen.queryByText("Loading…")).toBeNull());

    expect(screen.getByText(RECOVERY)).toBeTruthy();
    // The key exists now, so the setup form must not come back under the card.
    expect(screen.queryByRole("button", { name: "Create key" })).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "I've saved it" }));
    await waitFor(() => expect(screen.queryByText(RECOVERY)).toBeNull());
  });

  it("survives Account unmounting, as leaving the page does", async () => {
    await createKey();
    cleanup();

    render(() => (
      <Account me={{ name: "user", admin: false, hasAccountKey: true } as Me} onChange={() => {}} />
    ));
    expect(screen.getByText(RECOVERY)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "I've saved it" }));
    await waitFor(() => expect(screen.queryByText(RECOVERY)).toBeNull());
  });

  it("refetches /api/ui/me once dismissed after setup", async () => {
    await createKey();
    const before = server.meCalls;

    fireEvent.click(screen.getByRole("button", { name: "I've saved it" }));
    await waitFor(() => expect(server.meCalls).toBe(before + 1));
    await waitFor(() => expect(screen.queryByText("Loading…")).toBeNull());
    expect(screen.queryByText(RECOVERY)).toBeNull();
    expect(screen.queryByRole("button", { name: "Create key" })).toBeNull();
  });
});
