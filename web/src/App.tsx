import {
  createResource,
  createSignal,
  ErrorBoundary,
  Match,
  onCleanup,
  Show,
  Switch,
} from "solid-js";
import { Account } from "./Account";
import { Admin } from "./Admin";
import { Aliases } from "./Aliases";
import { api, call, type Me, SignedOut } from "./api";
import { History } from "./History";
import { Tokens } from "./Tokens";

type Page = "aliases" | "history" | "tokens" | "account" | "admin";

function currentPage(): Page {
  const h = location.hash.slice(1);
  return h === "tokens" || h === "admin" || h === "account" || h === "history" ? h : "aliases";
}

export function App() {
  const [me, { refetch }] = createResource(async () => {
    try {
      return await call(api.GET("/api/ui/me"));
    } catch (e) {
      if (e instanceof SignedOut) return null;
      throw e;
    }
  });
  const [page, setPage] = createSignal<Page>(currentPage());
  const onHash = () => setPage(currentPage());
  window.addEventListener("hashchange", onHash);
  onCleanup(() => window.removeEventListener("hashchange", onHash));

  return (
    <Switch>
      <Match when={me.loading}>
        <div class="center muted">Loading…</div>
      </Match>
      <Match when={me.error}>
        <div class="center">
          <p class="error">The server can't be reached: {String(me.error)}</p>
        </div>
      </Match>
      <Match when={me() === null}>
        <SignIn />
      </Match>
      <Match when={me()}>
        {(m) => <Shell me={m()} page={page()} onChange={() => refetch()} />}
      </Match>
    </Switch>
  );
}

function SignIn() {
  return (
    <main class="center">
      <div class="card narrow">
        <h1 class="brand">hopmail</h1>
        <p class="muted">Sign in to manage your aliases and tokens.</p>
        <a class="button primary" href="/auth/login">
          Sign in
        </a>
      </div>
    </main>
  );
}

function Shell(props: { me: Me; page: Page; onChange: () => void }) {
  const link = (p: Page, label: string) => (
    <a href={`#${p}`} classList={{ active: props.page === p }}>
      {label}
    </a>
  );
  return (
    <>
      <header class="bar">
        <span class="brand">hopmail</span>
        <nav>
          {link("aliases", "Aliases")}
          {link("history", "History")}
          {link("tokens", "Tokens")}
          {link("account", "Account")}
          <Show when={props.me.admin}>{link("admin", "Admin")}</Show>
        </nav>
        <form method="post" action="/auth/logout" class="who">
          <span class="muted">{props.me.name}</span>
          <button type="submit" class="ghost">
            Sign out
          </button>
        </form>
      </header>
      <main>
        <ErrorBoundary
          fallback={(e) => (
            <p class="error">
              {e instanceof SignedOut ? "Your session ended. Reload to sign in." : String(e)}
            </p>
          )}
        >
          <Switch>
            <Match when={props.page === "aliases"}>
              <Aliases me={props.me} />
            </Match>
            <Match when={props.page === "tokens"}>
              <Tokens me={props.me} />
            </Match>
            <Match when={props.page === "history"}>
              <History me={props.me} />
            </Match>
            <Match when={props.page === "account"}>
              <Account me={props.me} onChange={props.onChange} />
            </Match>
            <Match when={props.page === "admin" && props.me.admin}>
              <Admin />
            </Match>
          </Switch>
        </ErrorBoundary>
      </main>
    </>
  );
}
