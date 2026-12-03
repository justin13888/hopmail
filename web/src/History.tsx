import { createResource, For, Match, Show, Switch } from "solid-js";
import { Unlock } from "./Account";
import { api, call, listAliases, type Me } from "./api";
import { type HistoryRecord, identity, openHistory, openSealed } from "./keys";

function when(iso: string): string {
  return new Date(iso).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function size(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export function History(props: { me: Me }) {
  const [records] = createResource(identity, async () => {
    const page = await call(api.GET("/api/ui/history", { params: { query: {} } }));
    return (await openHistory(props.me.id, page)).reverse();
  });
  // Alias id → address: from the history's own `created` records, then the alias list.
  const [names] = createResource(
    () => ({ id: identity(), list: records() }),
    async ({ list }) => {
      const m = new Map<string, string>();
      for (const r of list ?? [])
        if (r.type === "created" && r.alias && r.email) m.set(r.alias, r.email);
      for (const a of await listAliases(props.me.accountId)) {
        const e = a.email ?? (a.sealedEmail ? await openSealed(a.sealedEmail) : null);
        if (e && !m.has(a.id)) m.set(a.id, e);
      }
      return m;
    },
  );
  const name = (id?: string) => (id && names()?.get(id)) ?? "an alias";

  const line = (r: HistoryRecord) => {
    switch (r.type) {
      case "created": {
        const site = r.url ?? r.forDomain;
        return (
          <>
            Created <strong>{r.email}</strong> via {r.via}, by {r.by}
            <Show when={site}> for {site}</Show>
            <Show when={r.description}>: “{r.description}”</Show>
            <Show when={r.tag}>
              {" "}
              <span class="tag">{r.tag}</span>
            </Show>
          </>
        );
      }
      case "changed":
        return (
          <>
            <strong>{name(r.alias)}</strong>: {(r.changes ?? []).join(", ")}, by {r.by}
          </>
        );
      case "arrivals":
        return (
          <>
            Since {when(r.from ?? r.at)}:{" "}
            <For each={r.aliases ?? []}>
              {(a, i) => (
                <>
                  {i() > 0 && "; "}
                  {a.messages} to <strong>{name(a.alias)}</strong> ({size(a.bytes)}, DMARC{" "}
                  {Object.entries(a.dmarc)
                    .map(([k, v]) => `${k} ${v}`)
                    .join(", ")}
                  )
                </>
              )}
            </For>
          </>
        );
    }
  };

  return (
    <section>
      <div class="heading">
        <h2>History</h2>
      </div>
      <Switch>
        <Match when={!props.me.hasAccountKey}>
          <p class="card notice small">
            History is sealed to your account key: <a href="#account">set one up</a> to start
            keeping it.
          </p>
        </Match>
        <Match when={!identity()}>
          <Unlock />
        </Match>
        <Match when={records.loading}>
          <p class="muted">Opening…</p>
        </Match>
        <Match when={records.error}>
          <p class="error">{String(records.error)}</p>
        </Match>
        <Match when={(records() ?? []).length === 0}>
          <p class="muted empty">Nothing yet.</p>
        </Match>
        <Match when={records()}>
          <table class="list">
            <tbody>
              <For each={records()}>
                {(r) => (
                  <tr>
                    <td class="muted nowrap">{when(r.at)}</td>
                    <td>{line(r)}</td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </Match>
      </Switch>
    </section>
  );
}
