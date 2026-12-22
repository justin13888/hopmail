import { cleanup, render, screen, waitFor } from "@solidjs/testing-library";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

// A fake relay: who's signed in, and what each page reads.
const server = vi.hoisted(() => ({ me: null as unknown, down: false }));

vi.mock("./api", async (original) => {
  const real = await original<typeof import("./api")>();
  const ok = (data: unknown) => ({ data, response: { status: 200, ok: true } as Response });
  const data: Record<string, unknown> = {
    "/api/ui/tokens": [
      { id: "t1", name: "Bitwarden", scope: "create", createdAt: "2026-01-01T00:00:00Z" },
    ],
    "/api/ui/admin/queue": {
      messages: 3,
      maxMessages: 100,
      bytes: 2048,
      maxBytes: 1 << 20,
      refusing: false,
      oldest: null,
    },
    "/api/ui/admin/users": [
      {
        id: "u1",
        name: "someone",
        admin: true,
        hasTarget: false,
        chosenAliases: 1,
        chosenAliasLimit: 5,
        delegates: [],
        createdAt: "2026-01-01T00:00:00Z",
      },
    ],
  };
  const fake = {
    GET: async (path: string) => {
      if (server.down) throw new TypeError("Failed to fetch");
      if (path === "/api/ui/me") {
        if (server.me === null) return { error: {}, response: { status: 401, ok: false } };
        return ok(server.me);
      }
      if (path in data) return ok(data[path]);
      throw new Error(`unexpected GET ${path}`);
    },
  };
  return { ...real, api: fake, listAliases: async () => [] };
});

const ME = {
  id: "u1",
  name: "someone",
  admin: true,
  hasAccountKey: false,
  accountId: "a1",
  domains: ["example.test"],
  classes: [],
  chosenAliasLimit: 5,
  bitwardenAddy: false,
  publicUrl: "https://mx.example.test",
  delegates: [],
  delegated: [],
};

beforeEach(() => {
  server.me = ME;
  server.down = false;
  location.hash = "";
});

afterEach(cleanup);

describe("the app shell", () => {
  it("offers sign-in when signed out", async () => {
    server.me = null;
    render(() => <App />);
    expect(await screen.findByRole("link", { name: "Sign in" })).toBeTruthy();
  });

  it("says so when the server can't be reached", async () => {
    server.down = true;
    render(() => <App />);
    expect(await screen.findByText(/The server can't be reached/)).toBeTruthy();
  });

  it("follows the hash from page to page", async () => {
    render(() => <App />);
    expect(await screen.findByRole("heading", { name: "Aliases" })).toBeTruthy();

    location.hash = "#tokens";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    expect(await screen.findByText("Bitwarden")).toBeTruthy();

    location.hash = "#history";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    expect(await screen.findByText(/History is sealed to your account key/)).toBeTruthy();

    location.hash = "#account";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    expect(await screen.findByRole("button", { name: "Create key" })).toBeTruthy();

    location.hash = "#admin";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    expect(await screen.findByText("2.0 KiB / 1.0 MiB")).toBeTruthy();
    await waitFor(() => expect(screen.getByText("1 / 5")).toBeTruthy());
  });
});
