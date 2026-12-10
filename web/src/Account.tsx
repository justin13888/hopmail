import { createResource, createSignal, Match, Show, Switch } from "solid-js";
import { api, call, type Me } from "./api";
import {
  type AccountKeyBody,
  adopt,
  createAccountKey,
  identity,
  lock,
  rewrap,
  unlockWithPassphrase,
  unlockWithRecovery,
} from "./keys";

const MIN_PASSPHRASE = 12;

function message(e: unknown): string {
  return String(e instanceof Error ? e.message : e);
}

async function store(body: AccountKeyBody) {
  await call(api.PUT("/api/ui/account-key", { body }));
}

/** Reads two matching passphrases from a form, or throws. */
function passphrases(form: HTMLFormElement): string {
  const f = new FormData(form);
  const p = String(f.get("passphrase") ?? "");
  if (p.length < MIN_PASSPHRASE) {
    throw new Error(`Use at least ${MIN_PASSPHRASE} characters`);
  }
  if (p !== String(f.get("confirm") ?? "")) throw new Error("The passphrases differ");
  return p;
}

/**
 * A recovery key not yet dismissed. Module state, not a component's: a `/api/ui/me` refetch swaps
 * the whole page for "Loading…", and leaving the Account page unmounts it, and either would
 * otherwise lose a key that is never shown again.
 */
const [recovery, setRecovery] = createSignal("");

/**
 * "Lock now": forgets the identity and any recovery key still on screen, which opens the account
 * key as well as the passphrase does. A lost one can be replaced from "Change passphrase".
 */
function lockAll() {
  setRecovery("");
  lock();
}

/** Shown once: the recovery key, until the user says it's saved. */
function RecoveryKey(props: { value: string; onDone: () => void }) {
  return (
    <div class="card notice">
      <p>
        <strong>Your recovery key.</strong> It opens your account key if you forget the passphrase,
        and it isn't shown again. Write it down and keep it somewhere safe.
      </p>
      <code class="secret">{props.value}</code>
      <div class="row">
        <button
          type="button"
          class="ghost"
          onClick={() => navigator.clipboard.writeText(props.value)}
        >
          Copy
        </button>
        <button type="button" class="primary" onClick={props.onDone}>
          I've saved it
        </button>
      </div>
    </div>
  );
}

function Setup() {
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");

  const submit = async (e: SubmitEvent) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const made = await createAccountKey(passphrases(e.currentTarget as HTMLFormElement));
      await store(made.body);
      adopt(made.identity);
      setRecovery(made.recovery);
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form class="card create" onSubmit={submit}>
      <h3>Set up your account key</h3>
      <p class="muted small">
        New aliases' addresses and their history are sealed to a key only your browser can open,
        with this passphrase. The server can't read them, and can't reset the passphrase: if you
        lose both it and the recovery key, they're gone. Aliases made before this keep no address.
      </p>
      <label>
        Passphrase
        <input name="passphrase" type="password" autocomplete="new-password" required />
      </label>
      <label>
        Again
        <input name="confirm" type="password" autocomplete="new-password" required />
      </label>
      <Show when={error()}>
        <p class="error">{error()}</p>
      </Show>
      <div class="row">
        <button type="submit" class="primary" disabled={busy()}>
          {busy() ? "Making the key…" : "Create key"}
        </button>
      </div>
    </form>
  );
}

/** The unlock form, also used as a banner above the alias list. */
export function Unlock(props: { compact?: boolean }) {
  const [body] = createResource(() => call(api.GET("/api/ui/account-key")));
  const [useRecovery, setUseRecovery] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");

  const submit = async (e: SubmitEvent) => {
    e.preventDefault();
    const b = body();
    if (!b) return;
    const secret = String(new FormData(e.currentTarget as HTMLFormElement).get("secret") ?? "");
    setError("");
    setBusy(true);
    try {
      if (useRecovery()) await unlockWithRecovery(b, secret);
      else await unlockWithPassphrase(b, secret);
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form class="card inline" onSubmit={submit}>
      <span class="muted small">
        {props.compact ? "Addresses are sealed." : "Your account key is locked."}
      </span>
      <input
        name="secret"
        type={useRecovery() ? "text" : "password"}
        placeholder={useRecovery() ? "Recovery key" : "Passphrase"}
        autocomplete={useRecovery() ? "off" : "current-password"}
        required
      />
      <button type="submit" class="primary" disabled={busy() || !body()}>
        {busy() ? "Unlocking…" : "Unlock"}
      </button>
      <button type="button" class="ghost" onClick={() => setUseRecovery(!useRecovery())}>
        {useRecovery() ? "Use passphrase" : "Use recovery key"}
      </button>
      <Show when={error()}>
        <p class="error">{error()}</p>
      </Show>
    </form>
  );
}

function Change() {
  const [body] = createResource(() => call(api.GET("/api/ui/account-key")));
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");
  const [done, setDone] = createSignal("");

  const submit = async (e: SubmitEvent) => {
    e.preventDefault();
    const form = e.currentTarget as HTMLFormElement;
    const b = body();
    if (!b) return;
    setError("");
    setDone("");
    setBusy(true);
    try {
      const fresh = new FormData(form).get("recovery") === "on";
      const r = await rewrap(b, passphrases(form), fresh);
      await store(r.body);
      form.reset();
      if (r.recovery) setRecovery(r.recovery);
      setDone(fresh ? "Passphrase and recovery key changed." : "Passphrase changed.");
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form class="card create" onSubmit={submit}>
      <h3>Change passphrase</h3>
      <label>
        New passphrase
        <input name="passphrase" type="password" autocomplete="new-password" required />
      </label>
      <label>
        Again
        <input name="confirm" type="password" autocomplete="new-password" required />
      </label>
      <label class="check">
        <input name="recovery" type="checkbox" /> Also make a new recovery key (the old one stops
        working)
      </label>
      <Show when={error()}>
        <p class="error">{error()}</p>
      </Show>
      <Show when={done()}>
        <p class="muted">{done()}</p>
      </Show>
      <div class="row">
        <button type="submit" class="primary" disabled={busy()}>
          {busy() ? "Saving…" : "Save"}
        </button>
        <button type="button" class="ghost" onClick={lockAll}>
          Lock now
        </button>
      </div>
    </form>
  );
}

export function Account(props: { me: Me; onChange: () => void }) {
  const dismiss = () => {
    setRecovery("");
    // Until `/api/ui/me` is fetched again it still says there's no key, as it did before setup.
    if (!props.me.hasAccountKey) props.onChange();
  };
  return (
    <section>
      <div class="heading">
        <h2>Account key</h2>
      </div>
      <Show when={recovery()}>{(r) => <RecoveryKey value={r()} onDone={dismiss} />}</Show>
      <Switch>
        <Match when={!props.me.hasAccountKey}>
          {/* The key exists once its recovery key is up: don't offer to make another. */}
          <Show when={!recovery()}>
            <Setup />
          </Show>
        </Match>
        <Match when={!identity()}>
          <Unlock />
        </Match>
        <Match when={identity()}>
          <Change />
        </Match>
      </Switch>
    </section>
  );
}
