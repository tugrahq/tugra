import { useEffect, useId, useState, type FormEvent } from "react";
import {
  auditPath,
  describeParty,
  detailsText,
  filterProblem,
  filtersFromSearch,
  formatEventTime,
  fromLocalInput,
  isActive,
  knownActions,
  listAuditEvents,
  noFilters,
  objectPath,
  outcomes,
  toLocalInput,
  wasTruncated,
  type AuditEvent,
  type Filters,
  type Party,
} from "./audit";
import type { Context } from "./context";
import { holds } from "./manage";
import { Header, ListFooter, Notice, Select, Status, usePaged } from "./ui";
import { t } from "./i18n";

const tone = { success: "ok", failure: "warn", denied: "off" } as const;

export function AuditScreen(props: { ctx: Context }) {
  const { ctx } = props;
  const [state, setState] = useState(() => filtersFromSearch(window.location.search));
  // The back button and the forward button change the address without a reload.
  useEffect(() => {
    const onPop = () => setState(filtersFromSearch(window.location.search));
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  const apply = (filters: Filters) => {
    window.history.pushState(null, "", auditPath(ctx.tenantParam, filters));
    setState({ filters, ignored: [] });
  };
  return (
    <>
      <Header title={t("common.audit_log")} />
      {!holds(ctx.caller, "tugra:audit:read") ? (
        <p className="muted">{t("auditlog.you_do_not_have_the")}</p>
      ) : (
        <>
          {state.ignored.length > 0 && <Notice kind="error">{t("auditlog.the_address_named_a_filter")}{" "}{state.ignored.join(", ")}.</Notice>}
          <FilterBar key={JSON.stringify(state.filters)} filters={state.filters} onApply={apply} />
          <EventList ctx={ctx} filters={state.filters} onClear={() => apply(noFilters)} />
        </>
      )}
    </>
  );
}

function FilterBar(props: { filters: Filters; onApply: (f: Filters) => void }) {
  const { filters } = props;
  const [from, setFrom] = useState(toLocalInput(filters.from));
  const [to, setTo] = useState(toLocalInput(filters.to));
  const [action, setAction] = useState(filters.action);
  const [outcome, setOutcome] = useState(filters.outcome);
  const [actorId, setActorId] = useState(filters.actorId);
  const [targetType, setTargetType] = useState(filters.targetType);
  const [targetId, setTargetId] = useState(filters.targetId);
  const [more, setMore] = useState(filters.actorId !== "" || filters.targetType !== "" || filters.targetId !== "");
  const [problem, setProblem] = useState("");
  const id = useId();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const next: Filters = {
      from: fromLocalInput(from),
      to: fromLocalInput(to),
      action: action.trim(),
      outcome,
      actorId: actorId.trim(),
      targetType: targetType.trim(),
      targetId: targetId.trim(),
    };
    const why = filterProblem(next, from, to);
    setProblem(why);
    if (why === "") props.onApply(next);
  };

  return (
    <form className="filters" role="search" aria-label={t("auditlog.filter_the_audit_log")} onSubmit={submit}>
      <div className="filter-row">
        <div className="field">
          <label htmlFor={`${id}-from`}>{t("common.from")}</label>
          <input id={`${id}-from`} type="datetime-local" min="1970-01-01T00:00" value={from} onChange={(e) => setFrom(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor={`${id}-to`}>{t("common.to")}</label>
          <input id={`${id}-to`} type="datetime-local" min="1970-01-01T00:00" value={to} onChange={(e) => setTo(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor={`${id}-action`}>{t("common.action")}</label>
          <input id={`${id}-action`} list={`${id}-actions`} maxLength={255} autoComplete="off" placeholder="user.sign_in" value={action} onChange={(e) => setAction(e.target.value)} />
          <datalist id={`${id}-actions`}>
            {knownActions.map((a) => (
              <option key={a} value={a} />
            ))}
          </datalist>
        </div>
        <div className="field">
          <label htmlFor={`${id}-outcome`}>{t("common.outcome")}</label>
          <Select id={`${id}-outcome`} value={outcome} onChange={(e) => setOutcome(e.target.value as Filters["outcome"])}>
            <option value="">{t("common.any")}</option>
            {outcomes.map((o) => (
              <option key={o} value={o}>
                {o[0]?.toUpperCase()}
                {o.slice(1)}
              </option>
            ))}
          </Select>
        </div>
      </div>
      {more && (
        <div className="filter-row" id={`${id}-more`}>
          <div className="field">
            <label htmlFor={`${id}-actor`}>{t("common.actor_id")}</label>
            <input id={`${id}-actor`} maxLength={255} autoComplete="off" value={actorId} onChange={(e) => setActorId(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor={`${id}-ttype`}>{t("common.target_type")}</label>
            <input id={`${id}-ttype`} maxLength={255} autoComplete="off" placeholder="user" value={targetType} onChange={(e) => setTargetType(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor={`${id}-tid`}>{t("common.target_id")}</label>
            <input id={`${id}-tid`} maxLength={255} autoComplete="off" value={targetId} onChange={(e) => setTargetId(e.target.value)} />
          </div>
        </div>
      )}
      {problem !== "" && <Notice kind="error">{problem}</Notice>}
      <div className="form-actions">
        <button type="submit">{t("common.apply_filters")}</button>
        <button type="button" className="link" aria-expanded={more} aria-controls={`${id}-more`} onClick={() => setMore(!more)}>
          {more ? t("common.fewer_filters") : t("common.more_filters")}
        </button>
        {isActive(filters) && (
          <button type="button" className="link" onClick={() => props.onApply(noFilters)}>
            {t("common.clear_filters")}
          </button>
        )}
      </div>
    </form>
  );
}

function EventList(props: { ctx: Context; filters: Filters; onClear: () => void }) {
  const { ctx, filters } = props;
  const paged = usePaged((after) => listAuditEvents(ctx.tenant, filters, after), [ctx.tenant, JSON.stringify(filters)]);
  const filtered = isActive(filters);
  return (
    <>
      <ul className="rows" aria-label={t("common.audit_events")}>
        {paged.items.map((e) => (
          <EventRow key={e.id} ctx={ctx} event={e} />
        ))}
      </ul>
      <ListFooter paged={paged} empty={filtered ? t("auditlog.no_event_matches_these_filters") : <NoEvents ctx={ctx} />} />
    </>
  );
}

/** The quiet note of a tenant without events. A system administrator can go on to the events of the system realm. */
export function NoEvents(props: { ctx: Context }) {
  const { ctx } = props;
  return (
    <>
      {t("auditlog.no_events_for", { tenant: ctx.tenant === "system" ? t("auditlog.the_system_realm") : ctx.tenant })}
      {ctx.caller.system && ctx.tenant !== "system" && (
        <>
          {" "}
          <a href={auditPath("system")}>{t("auditlog.show_system_events")}</a>
        </>
      )}
    </>
  );
}

function EventRow(props: { ctx: Context; event: AuditEvent }) {
  const { ctx, event: e } = props;
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <li className="event">
      <div className="event-line">
        <button type="button" className="link event-toggle" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
          {e.action !== "" ? e.action : t("common.no_action")}
        </button>
        <div className="muted">
          {formatEventTime(e.at)} · {describeParty(e.actor)}
          {e.target.type !== "" && <> · {describeParty(e.target)}</>}
        </div>
      </div>
      <Status tone={tone[e.outcome]}>{t(`auditlog.outcome_${e.outcome}`)}</Status>
      {open && <EventDetail id={id} ctx={ctx} event={e} />}
    </li>
  );
}

function PartyValue(props: { ctx: Context; party: Party; action: string }) {
  const { ctx, party, action } = props;
  const href = objectPath(party, action, ctx.tenant, ctx.tenantParam);
  const label = describeParty(party);
  return (
    <>
      {href === undefined ? label : <a href={href}>{label}</a>}
      {party.realm !== "" && <span className="muted"> ({t("auditlog.realm", { realm: party.realm })})</span>}
    </>
  );
}

export function EventDetail(props: { id: string; ctx: Context; event: AuditEvent }) {
  const { ctx, event: e } = props;
  return (
    <div className="event-detail" id={props.id}>
      <dl className="facts">
        <dt>{t("common.time")}</dt>
        <dd>
          {formatEventTime(e.at)} <span className="muted mono">{e.at}</span>
        </dd>
        <dt>{t("common.event_id")}</dt>
        <dd className="mono">{e.id}</dd>
        <dt>{t("common.actor")}</dt>
        <dd>
          <PartyValue ctx={ctx} party={e.actor} action={e.action} />
        </dd>
        <dt>{t("common.target")}</dt>
        <dd>{e.target.type === "" && e.target.id === "" ? t("auditlog.no_party") : <PartyValue ctx={ctx} party={e.target} action={e.action} />}</dd>
        <dt>{t("common.details")}</dt>
        <dd>
          <pre className="json" tabIndex={0 /* NOSONAR: a block that scrolls needs the keyboard (axe scrollable-region-focusable) */} aria-label={t("auditlog.details_of_the_event")}>
            {detailsText(e.details)}
          </pre>
          {wasTruncated(e) && <span className="muted">{t("auditlog.some_details_were_too_large")}</span>}
        </dd>
      </dl>
    </div>
  );
}
