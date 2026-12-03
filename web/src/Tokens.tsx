import { createResource, createSignal, For, Show } from "solid-js";
import { api, call, type Me } from "./api";

export function Tokens(props: { me: Me }) {
  const [tokens, { refetch }] = createResource(() => call(api.GET("/api/ui/tokens")));
  const [secret, setSecret] = createSignal<{ name: string; value: string } | null>(null);
  const [error, setError] = createSignal("");

  const create = async (e: SubmitEvent) => {
    e.preventDefault();
    const form = e.currentTarget as HTMLFormElement;
    const f = new FormData(form);
    const body = { name: String(f.get("name") ?? "").trim(), scope: String(f.get("scope")) };
    setError("");
    try {
      const issued = await call(api.POST("/api/ui/tokens", { body }));
      setSecret({ name: issued.token.name, value: issued.secret });
      form.reset();
      await refetch();
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err));
    }
  };

  const revoke = async (id: string, name: string) => {
    if (!confirm(`Revoke “${name}”? Anything using it stops working.`)) return;
    await call(api.DELETE("/api/ui/tokens/{id}", { params: { path: { id } } }));
    await refetch();
  };

  return (
    <section>
      <div class="heading">
        <h2>API tokens</h2>
      </div>
      <Show when={secret()}>
        {(s) => (
          <div class="card notice">
            <p>
              <strong>{s().name}</strong>: copy this now, it isn't shown again.
            </p>
            <code class="secret">{s().value}</code>
            <div class="row">
              <button
                type="button"
                class="primary"
                onClick={() => navigator.clipboard.writeText(s().value)}
              >
                Copy
              </button>
              <button type="button" class="ghost" onClick={() => setSecret(null)}>
                Done
              </button>
            </div>
          </div>
        )}
      </Show>
      <form class="card inline" onSubmit={create}>
        <input name="name" placeholder="Name, e.g. Bitwarden" required maxlength="64" />
        <select name="scope" aria-label="Scope">
          <option value="create">create: make aliases only</option>
          <option value="manage">manage: everything</option>
        </select>
        <button type="submit" class="primary">
          Create token
        </button>
      </form>
      <Show when={error()}>
        <p class="error">{error()}</p>
      </Show>
      <Show when={(tokens() ?? []).length > 0} fallback={<p class="muted empty">No tokens yet.</p>}>
        <table class="list">
          <thead>
            <tr>
              <th>Name</th>
              <th>Scope</th>
              <th>Created</th>
              <th>Last used</th>
              <th />
            </tr>
          </thead>
          <tbody>
            <For each={tokens()}>
              {(t) => (
                <tr>
                  <td>{t.name}</td>
                  <td>
                    <span class="tag">{t.scope}</span>
                  </td>
                  <td>{new Date(t.createdAt).toLocaleDateString()}</td>
                  <td>{t.lastUsedAt ? new Date(t.lastUsedAt).toLocaleString() : "never"}</td>
                  <td class="actions">
                    <button type="button" class="ghost danger" onClick={() => revoke(t.id, t.name)}>
                      Revoke
                    </button>
                  </td>
                </tr>
              )}
            </For>
          </tbody>
        </table>
      </Show>
      <Show when={props.me.bitwardenAddy}>
        <div class="card help">
          <h3>Bitwarden</h3>
          <p class="muted">
            Generator → Username → Forwarded email alias → <strong>Addy.io</strong>, then:
          </p>
          <dl>
            <dt>Server URL</dt>
            <dd>
              <code>{props.me.publicUrl}</code>
            </dd>
            <dt>API access token</dt>
            <dd>a token with scope create</dd>
            <dt>Domain name</dt>
            <dd>
              <code>{props.me.domains[0]}</code>
            </dd>
          </dl>
        </div>
      </Show>
    </section>
  );
}
