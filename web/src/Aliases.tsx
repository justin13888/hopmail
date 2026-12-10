import { createMemo, createResource, createSignal, For, Match, Show, Switch } from "solid-js";
import { Unlock } from "./Account";
import {
  type AliasState,
  createAlias,
  keepAddress,
  listAliases,
  type MaskedEmail,
  type Me,
  updateAlias,
} from "./api";
import { identity, openSealed } from "./keys";

const STATES: AliasState[] = ["enabled", "pending", "paused", "disabled", "deleted"];

const HELP: Record<AliasState, string> = {
  pending: "Created; enabled by its first message, removed if none arrives in time",
  enabled: "Delivered normally",
  disabled: "Delivered to junk",
  paused: "Refused for now; senders retry later",
  deleted: "Refused for good; the address is never reused",
};

function when(iso: string | null): string {
  if (!iso) return "never";
  const d = new Date(iso);
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function Aliases(props: { me: Me }) {
  const account = () => props.me.accountId;
  const [aliases, { mutate, refetch }] = createResource(account, listAliases);
  const [filter, setFilter] = createSignal<AliasState | "all">("all");
  const [query, setQuery] = createSignal("");
  const [error, setError] = createSignal("");
  const [copied, setCopied] = createSignal("");
  // A new address the relay doesn't keep (no account key yet): on screen until dismissed.
  const [once, setOnce] = createSignal("");
  // Addresses the relay holds only sealed to the account key, opened here once unlocked.
  const [opened] = createResource(
    () => ({ list: aliases(), id: identity() }),
    async ({ list, id }) => {
      const m = new Map<string, string>();
      if (!id || !list) return m;
      await Promise.all(
        list.map(async (a) => {
          const e = a.sealedEmail ? await openSealed(a.sealedEmail) : null;
          if (e) m.set(a.id, e);
        }),
      );
      return m;
    },
  );
  const address = (a: MaskedEmail) => a.email ?? opened()?.get(a.id) ?? null;

  const shown = createMemo(() => {
    const q = query().trim().toLowerCase();
    return (aliases() ?? []).filter(
      (a) =>
        (filter() === "all" ? a.state !== "deleted" : a.state === filter()) &&
        (!q || (address(a) ?? "").includes(q)),
    );
  });

  const act = async (f: () => Promise<unknown>) => {
    setError("");
    try {
      await f();
      await refetch();
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e));
    }
  };

  const setState = (a: MaskedEmail, state: AliasState) => {
    if (
      state === "deleted" &&
      !confirm(`Delete ${address(a) ?? "this alias"} for good? Mail to it will bounce.`)
    ) {
      return;
    }
    // Optimistic: the row moves at once, and the refetch corrects it if the server disagreed.
    mutate((list) => list?.map((x) => (x.id === a.id ? { ...x, state } : x)));
    act(() => updateAlias(account(), a.id, { state }));
  };

  const copy = async (email: string) => {
    await navigator.clipboard.writeText(email);
    setCopied(email);
    setTimeout(() => setCopied(""), 1500);
  };

  const created = (a: MaskedEmail) => {
    if (a.email && !a.sealedEmail) setOnce(a.email);
    act(async () => a.email && copy(a.email));
  };

  const keep = (a: MaskedEmail) => {
    const typed = prompt(
      "Type this alias's address to keep it, sealed to your account key. " +
        "Find it in mail it received, in the X-Hopmail-Original-To header.",
    );
    if (typed?.trim()) act(() => keepAddress(a.id, typed.trim()));
  };

  return (
    <section>
      <div class="heading">
        <h2>Aliases</h2>
        <CreateAlias
          me={props.me}
          chosen={(aliases() ?? []).filter((a) => a.chosen).length}
          onCreate={created}
        />
      </div>
      <Show when={once()}>
        {(email) => (
          <div class="card notice">
            <p>
              <strong>Shown once:</strong> without an account key this address isn't kept, so it
              won't appear here again. Copy it now; once you{" "}
              <a href="#account">set up your account key</a> you can keep it by typing it back.
            </p>
            <code class="secret">{email()}</code>
            <div class="row">
              <button type="button" class="primary" onClick={() => copy(email())}>
                Copy
              </button>
              <Show when={copied() === email()}>
                <span class="toast">copied</span>
              </Show>
              <button type="button" class="ghost" onClick={() => setOnce("")}>
                Done
              </button>
            </div>
          </div>
        )}
      </Show>
      <Switch>
        <Match when={!props.me.hasAccountKey}>
          <p class="card notice small">
            Addresses aren't kept unless they're sealed to your key:{" "}
            <a href="#account">set up your account key</a> so you can see them later.
          </p>
        </Match>
        <Match when={!identity()}>
          <Unlock compact />
        </Match>
      </Switch>
      <Show when={error()}>
        <p class="error">{error()}</p>
      </Show>
      <div class="toolbar">
        <input
          type="search"
          placeholder="Search"
          value={query()}
          onInput={(e) => setQuery(e.currentTarget.value)}
        />
        <div class="chips">
          <For each={["all", ...STATES] as const}>
            {(s) => (
              <button
                type="button"
                classList={{ chip: true, on: filter() === s }}
                onClick={() => setFilter(s)}
              >
                {s}
              </button>
            )}
          </For>
        </div>
      </div>
      <Show when={!aliases.loading} fallback={<p class="muted">Loading…</p>}>
        <Show when={shown().length > 0} fallback={<p class="muted empty">No aliases here.</p>}>
          <table class="list">
            <thead>
              <tr>
                <th>Address</th>
                <th>State</th>
                <th class="num">Messages</th>
                <th>Last message</th>
                <th>Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              <For each={shown()}>
                {(a) => (
                  <tr classList={{ dim: a.state === "deleted" }}>
                    <td>
                      <Show
                        when={address(a)}
                        fallback={
                          <>
                            <span
                              class="muted"
                              title={
                                a.sealedEmail
                                  ? "Sealed to your account key: unlock to see it"
                                  : "Made before your account key, so not kept"
                              }
                            >
                              {a.sealedEmail ? "sealed address" : "address not kept"}
                            </span>
                            <Show when={!a.sealedEmail && props.me.hasAccountKey}>
                              {" "}
                              <button
                                type="button"
                                class="ghost"
                                title="Type its address to keep it, sealed to your account key"
                                onClick={() => keep(a)}
                              >
                                Keep…
                              </button>
                            </Show>
                          </>
                        }
                      >
                        {(email) => (
                          <>
                            <button
                              type="button"
                              class="address"
                              title="Copy"
                              onClick={() => copy(email())}
                            >
                              {email()}
                            </button>
                            <Show when={copied() === email()}>
                              <span class="toast">copied</span>
                            </Show>
                          </>
                        )}
                      </Show>
                      <Show when={a.class !== "direct"}>
                        <span class="tag">{a.class}</span>
                      </Show>
                    </td>
                    <td>
                      <span class={`state ${a.state}`} title={HELP[a.state]}>
                        {a.state}
                      </span>
                    </td>
                    <td class="num">{a.messageCount}</td>
                    <td>{when(a.lastMessageAt)}</td>
                    <td title={`by ${a.createdBy}`}>{when(a.createdAt)}</td>
                    <td class="actions">
                      <Show when={a.state !== "deleted"}>
                        <select
                          aria-label="Change state"
                          onChange={(e) => {
                            const v = e.currentTarget.value as AliasState;
                            e.currentTarget.value = "";
                            if (v) setState(a, v);
                          }}
                        >
                          <option value="" disabled selected>
                            Change…
                          </option>
                          <For each={STATES.filter((s) => s !== a.state && s !== "pending")}>
                            {(s) => <option value={s}>{s}</option>}
                          </For>
                        </select>
                      </Show>
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </Show>
      </Show>
    </section>
  );
}

/**
 * `chosen` counts the user's chosen addresses, deleted ones included: the relay holds them to
 * `me.chosenAliasLimit`, and deleted addresses are never given out again.
 */
function CreateAlias(props: { me: Me; chosen: number; onCreate: (a: MaskedEmail) => void }) {
  const [open, setOpen] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");
  const atLimit = () => props.chosen >= props.me.chosenAliasLimit;

  const submit = async (e: SubmitEvent) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget as HTMLFormElement);
    const fields: Record<string, unknown> = { state: "enabled" };
    for (const k of ["domain", "class", "forDomain", "description", "tag"]) {
      const v = String(f.get(k) ?? "").trim();
      if (v && !(k === "class" && v === "direct")) fields[k] = v;
    }
    const local = String(f.get("local") ?? "").trim();
    if (local) {
      fields.email = `${local}@${fields.domain ?? props.me.domains[0]}`;
      delete fields.domain;
    }
    setBusy(true);
    setError("");
    try {
      props.onCreate(await createAlias(props.me.accountId, fields));
      setOpen(false);
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Show
      when={open()}
      fallback={
        <button type="button" class="primary" onClick={() => setOpen(true)}>
          New alias
        </button>
      }
    >
      <form class="card create" onSubmit={submit}>
        <label>
          Address
          <input
            name="local"
            placeholder={atLimit() ? "generated (limit reached)" : "generated, or choose one"}
            disabled={atLimit()}
            maxLength={64}
            autocomplete="off"
          />
        </label>
        <label>
          Domain
          <select name="domain">
            <For each={props.me.domains}>{(d) => <option value={d}>{d}</option>}</For>
          </select>
        </label>
        <p class="muted small">
          You've chosen {props.chosen} of {props.me.chosenAliasLimit} addresses you may choose.
          Deleted ones count, since nobody can take their address again, you included. Generated
          addresses don't count.
        </p>
        <Show when={props.me.classes.length > 0}>
          <label>
            Class
            <select name="class">
              <option value="direct">direct</option>
              <For each={props.me.classes}>{(c) => <option value={c}>{c}</option>}</For>
            </select>
          </label>
        </Show>
        <label>
          For site
          <input name="forDomain" placeholder="shop.example" autocomplete="off" />
        </label>
        <label>
          Note
          <input name="description" placeholder="optional" autocomplete="off" />
        </label>
        <label>
          Tag
          <input
            name="tag"
            placeholder="for filing, e.g. shopping"
            pattern="[A-Za-z0-9._\-]{1,64}"
            autocomplete="off"
          />
        </label>
        <p class="muted small">
          The site, note and tag are sealed to your drain's key: this server can't read them back.
          The tag arrives as an <code>X-Hopmail-Tag</code> header.
        </p>
        <Show when={error()}>
          <p class="error">{error()}</p>
        </Show>
        <div class="row">
          <button type="submit" class="primary" disabled={busy()}>
            Create and copy
          </button>
          <button type="button" class="ghost" onClick={() => setOpen(false)}>
            Cancel
          </button>
        </div>
      </form>
    </Show>
  );
}
