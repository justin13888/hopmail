import { createResource, For, Show } from "solid-js";
import { api, call } from "./api";

function bytes(n: number): string {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function Meter(props: { label: string; used: number; max: number; format: (n: number) => string }) {
  const pct = () => Math.min(100, (props.used / Math.max(1, props.max)) * 100);
  return (
    <div class="meter">
      <div class="meter-label">
        <span>{props.label}</span>
        <span class="muted">
          {props.format(props.used)} / {props.format(props.max)}
        </span>
      </div>
      <div class="meter-track">
        <div class="meter-fill" classList={{ hot: pct() > 80 }} style={{ width: `${pct()}%` }} />
      </div>
    </div>
  );
}

export function Admin() {
  const [queue] = createResource(() => call(api.GET("/api/ui/admin/queue")));
  const [users] = createResource(() => call(api.GET("/api/ui/admin/users")));
  return (
    <section>
      <div class="heading">
        <h2>Queue</h2>
      </div>
      <Show when={queue()}>
        {(q) => (
          <div class="card">
            <Show when={q().refusing}>
              <p class="error">Above the high-water mark: new mail is refused with 452.</p>
            </Show>
            <Meter label="Messages" used={q().messages} max={q().maxMessages} format={String} />
            <Meter label="Size" used={q().bytes} max={q().maxBytes} format={bytes} />
            <p class="muted small">
              Oldest message:{" "}
              {q().oldest ? new Date(q().oldest as string).toLocaleString() : "none"}
            </p>
          </div>
        )}
      </Show>
      <div class="heading">
        <h2>Users</h2>
      </div>
      <table class="list">
        <thead>
          <tr>
            <th>Name</th>
            <th>Id</th>
            <th>Target</th>
            <th>Since</th>
          </tr>
        </thead>
        <tbody>
          <For each={users()}>
            {(u) => (
              <tr>
                <td>
                  {u.name}
                  <Show when={u.admin}>
                    <span class="tag">admin</span>
                  </Show>
                </td>
                <td class="muted mono">{u.id}</td>
                <td>{u.hasTarget ? "own (sealed)" : "default"}</td>
                <td>{new Date(u.createdAt).toLocaleDateString()}</td>
              </tr>
            )}
          </For>
        </tbody>
      </table>
    </section>
  );
}
