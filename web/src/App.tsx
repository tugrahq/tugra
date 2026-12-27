import { useEffect, useState } from "react";
import { currentSession, whenSignedOut, type Session } from "./api";
import { rememberRealm, rememberedRealm, parse, signInPath } from "./route";
import { Shell } from "./Shell";
import { SignIn } from "./SignIn";
import { t } from "./i18n";

type State = { kind: "loading" } | { kind: "out" } | { kind: "in"; session: Session };

/** The title of the page is in index.html, which the build checks for. */
export function App() {
  const [state, setState] = useState<State>({ kind: "loading" });
  const route = parse(window.location.pathname);

  useEffect(() => {
    whenSignedOut(() => setState({ kind: "out" }));
    currentSession().then(
      (session) => setState(session === null ? { kind: "out" } : { kind: "in", session }),
      () => setState({ kind: "out" }),
    );
  }, []);

  if (state.kind === "loading") {
    return <p className="muted" role="status">{t("common.loading")}</p>;
  }
  if (state.kind === "in") {
    const active = route.kind === "screen" ? route.path : "";
    const rest = route.kind === "screen" ? route.rest : [];
    return (
      <Shell
        session={state.session}
        active={active}
        rest={rest}
        onSignedOut={() => {
          rememberRealm(state.session.realm);
          setState({ kind: "out" });
          window.location.assign(signInPath(state.session.realm));
        }}
      />
    );
  }
  // A tenant signs in at /admin/t/<tenant>. Any other path asks for the sign-in
  // of the realm that was used last, the system realm at first.
  const realm = route.kind === "signin" ? route.realm : route.kind === "start" ? "system" : rememberedRealm();
  return (
    <SignIn
      realm={realm}
      onSession={(session) => {
        rememberRealm(session.realm);
        setState({ kind: "in", session });
      }}
    />
  );
}
