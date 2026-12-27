// The small pieces that the screens share: a message, a status, a section of a
// detail page, a button that asks first, and the hooks that load a list in
// pages and run one action. Nothing here knows about users.

import { useCallback, useEffect, useRef, useState, type ComponentPropsWithoutRef, type ReactNode } from "react";
import { Icon } from "./icons";
import { describeAction, isLocked, type Page } from "./manage";
import { t } from "./i18n";

/** A message that says what happened. An error is announced at once, a result politely. */
export function Notice(props: { kind: "error" | "ok"; children: ReactNode }) {
  return props.kind === "error" ? (
    <p className="error" role="alert">
      {props.children}
    </p>
  ) : (
    <p className="ok" role="status">
      {props.children}
    </p>
  );
}

/** A small dot and a short word. The word carries the meaning, the dot only helps. */
export function Status(props: { tone: "ok" | "warn" | "off"; children: ReactNode }) {
  return (
    <span className="status">
      <span className={`dot ${props.tone}`} aria-hidden="true" />
      {props.children}
    </span>
  );
}

/** The letters of a name for an avatar: the first of two words, or the first two of one. */
export function initials(name: string): string {
  const words = name.replace(/@.*$/, "").split(/\s+/).filter((w) => w !== "");
  const letters = words.length > 1 ? [...(words[0] ?? "")].slice(0, 1).concat([...(words[1] ?? "")].slice(0, 1)) : [...(words[0] ?? "")].slice(0, 2);
  return letters.join("").toUpperCase();
}

/** A round badge with the initials of a name. It is decoration: the name stands next to it. */
export function Avatar(props: { name: string }) {
  return (
    <span className="avatar" aria-hidden="true">
      {initials(props.name)}
    </span>
  );
}

/** A small word in a box: a value that is on or off. The word carries the meaning. */
export function Pill(props: { on?: boolean; children: ReactNode }) {
  return <span className={props.on === true ? "pill on" : "pill"}>{props.children}</span>;
}

/** A fact in a mono box: an id, a role, a key. */
export function Chip(props: { children: ReactNode }) {
  return <span className="chip">{props.children}</span>;
}

export function Breadcrumb(props: { trail: { label: string; href?: string }[] }) {
  return (
    <nav aria-label={t("common.breadcrumb")} className="crumbs">
      <ol>
        {props.trail.map((item, i) => (
          <li key={i} aria-current={item.href === undefined ? "page" : undefined}>
            {item.href === undefined ? item.label : <a href={item.href}>{item.label}</a>}
          </li>
        ))}
      </ol>
    </nav>
  );
}

/** The title of a screen with its one primary action. */
export function Header(props: { title: string; children?: ReactNode }) {
  return (
    <header>
      <h1>{props.title}</h1>
      {props.children}
    </header>
  );
}

/** A section of a detail page: the title and one line on the left, plain buttons on the right. */
export function Section(props: { title: string; value?: ReactNode; actions?: ReactNode; children?: ReactNode }) {
  return (
    <section className="section" aria-label={props.title}>
      <div className="section-head">
        <div>
          <h2>{props.title}</h2>
          {props.value !== undefined && <div className="value">{props.value}</div>}
        </div>
        {props.actions !== undefined && <div className="actions">{props.actions}</div>}
      </div>
      {props.children}
    </section>
  );
}

/** A checkbox with its label. */
export function Check(props: { id: string; label: string; checked: boolean; disabled?: boolean; describedBy?: string; onChange: (on: boolean) => void }) {
  return (
    <label className="check" htmlFor={props.id}>
      <input id={props.id} type="checkbox" checked={props.checked} disabled={props.disabled === true} aria-describedby={props.describedBy} onChange={(e) => props.onChange(e.target.checked)} />
      <span>{props.label}</span>
    </label>
  );
}

export function Field(props: { label: string; id: string; children: ReactNode; help?: string }) {
  return (
    <div className="field">
      <label htmlFor={props.id}>{props.label}</label>
      {props.children}
      {props.help !== undefined && (
        <span className="muted" id={`${props.id}-help`}>
          {props.help}
        </span>
      )}
    </div>
  );
}

/** The state of one action: running, failed with a message, or done. */
export interface Action {
  busy: boolean;
  error: string;
  /** Whether the answer was "managed by configuration", so the screen can lock. */
  locked: boolean;
  /** Runs the action and tells whether it worked. */
  run: (fn: () => Promise<void>) => Promise<boolean>;
  clear: () => void;
}

export function useAction(onLocked?: () => void): Action {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [locked, setLocked] = useState(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const run = useCallback(async (fn: () => Promise<void>) => {
    setBusy(true);
    setError("");
    try {
      await fn();
      return true;
    } catch (e) {
      if (mounted.current) {
        setError(describeAction(e));
        const locked = isLocked(e);
        setLocked(locked);
        if (locked) {
          onLocked?.();
        }
      }
      return false;
    } finally {
      if (mounted.current) {
        setBusy(false);
      }
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const clear = useCallback(() => setError(""), []);
  return { busy, error, locked, run, clear };
}

/** A dangerous action: a plain button that asks "Are you sure?" in place before it does anything. */
export function ConfirmButton(props: { label: string; question: ReactNode; confirm: string; disabled?: boolean; wide?: boolean; onConfirm: () => Promise<boolean> }) {
  const [asking, setAsking] = useState(false);
  const [working, setWorking] = useState(false);
  const cancel = useRef<HTMLButtonElement>(null);
  const open = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (asking) {
      cancel.current?.focus();
    }
  }, [asking]);
  if (!asking) {
    return (
      <button type="button" ref={open} disabled={props.disabled} onClick={() => setAsking(true)}>
        {props.label}
      </button>
    );
  }
  const close = () => {
    setAsking(false);
    // The button that opened the question comes back after this render.
    requestAnimationFrame(() => open.current?.focus());
  };
  return (
    <span
      className={props.wide === true ? "confirm wide" : "confirm"}
      role="group"
      aria-label={props.label}
      onKeyDown={(e) => {
        if (e.key === "Escape" && !working) {
          close();
        }
      }}
    >
      <span>{props.question}</span>
      <button
        type="button"
        className="danger"
        disabled={working}
        onClick={() => {
          setWorking(true);
          void props.onConfirm().then((done) => {
            setWorking(false);
            if (done) {
              setAsking(false);
            }
          });
        }}
      >
        {props.confirm}
      </button>
      <button type="button" ref={cancel} disabled={working} onClick={close}>
        {t("common.cancel")}
      </button>
    </span>
  );
}

export type Loaded<T> = { kind: "loading" } | { kind: "error"; message: string } | { kind: "ready"; data: T };

/** Loads one thing when the keys change. `reload` loads it again without the loading state. */
export function useLoad<T>(load: () => Promise<T>, keys: unknown[]): { state: Loaded<T>; reload: () => void } {
  const [state, setState] = useState<Loaded<T>>({ kind: "loading" });
  const [tick, setTick] = useState(0);
  const silent = useRef(false);
  useEffect(() => {
    let live = true;
    if (silent.current) {
      silent.current = false; // a reload keeps what is shown until the new answer is there
    } else {
      setState({ kind: "loading" });
    }
    load().then(
      (data) => live && setState({ kind: "ready", data }),
      (e: unknown) => live && setState({ kind: "error", message: describeAction(e) }),
    );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...keys, tick]);
  return {
    state,
    reload: () => {
      silent.current = true;
      setTick((t) => t + 1);
    },
  };
}

export interface Paged<T> {
  items: T[];
  more: boolean;
  loading: boolean;
  error: string;
  loadMore: () => void;
  reload: () => void;
}

/** The pages of a list with keyset pagination: the first page, then "Load more". */
export function usePaged<T>(fetchPage: (after?: string) => Promise<Page<T>>, keys: unknown[]): Paged<T> {
  const [items, setItems] = useState<T[]>([]);
  const [next, setNext] = useState<string | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [tick, setTick] = useState(0);
  const generation = useRef(0);
  const fetchRef = useRef(fetchPage);
  fetchRef.current = fetchPage;

  const get = useCallback((after: string | undefined, replace: boolean) => {
    const mine = ++generation.current;
    setLoading(true);
    setError("");
    fetchRef.current(after).then(
      (page) => {
        if (mine !== generation.current) return;
        setItems((old) => (replace ? page.items : [...old, ...page.items]));
        setNext(page.next);
        setLoading(false);
      },
      (e: unknown) => {
        if (mine !== generation.current) return;
        setError(describeAction(e));
        setLoading(false);
      },
    );
  }, []);

  useEffect(() => {
    get(undefined, true);
    return () => {
      generation.current++;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...keys, tick, get]);

  return {
    items,
    more: next !== undefined,
    loading,
    error,
    loadMore: () => get(next, false),
    reload: () => setTick((t) => t + 1),
  };
}

/** A native select with the same look as the tenant switcher: its own appearance, and a chevron that only decorates. */
export function Select(props: ComponentPropsWithoutRef<"select">) {
  const { children, ...rest } = props;
  return (
    <div className="select">
      <select {...rest}>{children}</select>
      <Icon name="updown" />
    </div>
  );
}

/** The part of a list below the rows: an error with a way to retry, an empty note, or "Load more". */
export function ListFooter(props: { paged: Paged<unknown>; empty: ReactNode }) {
  const { paged } = props;
  return (
    <div className="list-foot">
      {paged.error !== "" && (
        <p className="error" role="alert">
          {paged.error}{" "}
          <button type="button" className="link" onClick={paged.items.length === 0 ? paged.reload : paged.loadMore}>
            {t("common.try_again")}
          </button>
        </p>
      )}
      {paged.loading && (
        <p className="muted" role="status">
          {t("common.loading")}
        </p>
      )}
      {!paged.loading && paged.error === "" && paged.items.length === 0 && props.empty !== "" && <p className="muted">{props.empty}</p>}
      {!paged.loading && paged.more && (
        <button type="button" onClick={paged.loadMore}>
          {t("common.load_more")}
        </button>
      )}
    </div>
  );
}

/** What a screen shows while it loads or when loading failed. */
export function Gate<T>(props: { state: Loaded<T>; reload: () => void; children: (data: T) => ReactNode }) {
  const { state } = props;
  if (state.kind === "loading") {
    return (
      <p className="muted" role="status">
        {t("common.loading")}
      </p>
    );
  }
  if (state.kind === "error") {
    return (
      <p className="error" role="alert">
        {state.message}{" "}
        <button type="button" className="link" onClick={props.reload}>
          {t("common.try_again")}
        </button>
      </p>
    );
  }
  return <>{props.children(state.data)}</>;
}
