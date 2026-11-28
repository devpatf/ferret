import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import s from "./audit.module.css";
import { usePageTitle } from "../../app/title";
import { onStream } from "../../app/stream";
import { api, isApiError, saveResponse } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { AuditEvent, AuditEventDetail, Checkpoint } from "../../api/types";
import { useT, type TFunc } from "../../i18n";
import { Badge, Button, Card, CardHeader, Checkbox, Dialog, Drawer, Dot, Empty, ExplainPath, Field, HashChip, Icon, Input, JsonView, Kv, LabeledInput, Notice, PageHeader, Select, SkeletonRows, Who, cx, type Step } from "../../ui";
import { CATEGORIES, CATEGORY_ORDER, actorName, categoryOf, eventTone, isSealType, summarize, type Category } from "../../lib/events";
import { fullTime, hms, sep, seq as fseq } from "../../lib/fmt";
import { useDebounced, useMedia } from "../../lib/hooks";

const RANGES: Record<string, number> = { "1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400 };

export default function Audit() {
  const t = useT();
  usePageTitle(t("nav.audit"));
  const { seq: seqParam } = useParams();
  const selected = seqParam ? Number(seqParam) : null;
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const cat = (params.get("cat") ?? "all") as Category | "all";
  const range = params.get("range") ?? "";
  const severity = params.get("severity") ?? "";
  const outcome = params.get("outcome") ?? "";
  const qText = params.get("q") ?? "";
  const actor = params.get("actor") ?? "";
  const [qInput, setQInput] = useState(qText);
  const dq = useDebounced(qInput, 300);
  const narrow = useMedia("(max-width: 1180px)");
  const [exportOpen, setExportOpen] = useState(params.get("export") === "1");

  const set = (k: string, v: string) => {
    const n = new URLSearchParams(params);
    if (v && v !== "all") n.set(k, v);
    else n.delete(k);
    setParams(n, { replace: true });
  };
  useEffect(() => {
    if (dq !== qText) set("q", dq);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dq]);

  // "from" is rounded to the minute so the query key stays stable while the page is open.
  const [mountedAt] = useState(() => Math.floor(Date.now() / 60000) * 60000);
  const from = useMemo(() => (range && RANGES[range] ? new Date(mountedAt - RANGES[range]! * 1000).toISOString() : undefined), [range, mountedAt]);
  const filter = useMemo(
    () => ({ type: cat === "all" ? undefined : CATEGORIES[cat].join(","), severity: severity || undefined, outcome: outcome || undefined, q: qText || undefined, actor: actor || undefined, from }),
    [cat, severity, outcome, qText, actor, from],
  );
  const filtered = cat !== "all" || !!severity || !!outcome || !!qText || !!actor || !!range;
  const list = useInfiniteQuery(q.audit(filter));
  const integrity = useQuery(q.integrity());

  // live events from SSE, prepended (only those matching the client-side checkable filters)
  const [live, setLive] = useState<AuditEvent[]>([]);
  const [newSeq, setNewSeq] = useState<number | null>(null);
  useEffect(() => setLive([]), [filter]);
  useEffect(
    () =>
      onStream((name, data) => {
        if (name !== "audit") return;
        const e = data as AuditEvent;
        if (!e || typeof e.seq !== "number") return;
        if (cat !== "all" && categoryOf(e.type) !== cat) return;
        if (severity && e.severity !== severity) return;
        if (outcome && e.outcome !== outcome) return;
        if (actor && actorName(e) !== actor) return;
        if (qText && !JSON.stringify(e).toLowerCase().includes(qText.toLowerCase())) return;
        setLive((l) => (l.some((x) => x.seq === e.seq) ? l : [e, ...l].slice(0, 500)));
        setNewSeq(e.seq);
      }),
    [cat, severity, outcome, actor, qText],
  );

  const rows = useMemo(() => {
    const fetched = list.data?.pages.flatMap((p) => p.items ?? []) ?? [];
    const top = fetched[0]?.seq ?? 0;
    return [...live.filter((e) => e.seq > top), ...fetched];
  }, [list.data, live]);

  const open = (seq: number) => nav({ pathname: `/audit/${seq}`, search: params.toString() }, { replace: !!selected });
  const close = () => nav({ pathname: "/audit", search: params.toString() });

  const total = integrity.data?.events_total ?? integrity.data?.head.seq;

  return (
    <>
      <PageHeader
        title={t("nav.audit")}
        description={t("audit.lead")}
        actions={
          <Button icon="download" onClick={() => setExportOpen(true)}>
            {t("audit.export")}
          </Button>
        }
      />
      <div className={s.toolbar}>
        <div className={s.filters} role="group" aria-label={t("audit.categories")}>
          <button type="button" className={s.fchip} aria-pressed={cat === "all"} onClick={() => set("cat", "all")}>
            {t("common.all")}
          </button>
          {CATEGORY_ORDER.map((c) => (
            <button key={c} type="button" className={s.fchip} aria-pressed={cat === c} onClick={() => set("cat", c)}>
              <span className={cx(s.cdot, s[`cat-${c}`])} />
              {t(`audit.cat.${c}`)}
            </button>
          ))}
        </div>
        <div className={s.more}>
          <Select aria-label={t("audit.range")} value={range} onChange={(e) => set("range", e.target.value)}>
            <option value="">{t("audit.rangeAll")}</option>
            {Object.keys(RANGES).map((r) => (
              <option key={r} value={r}>
                {t(`audit.range.${r}`)}
              </option>
            ))}
          </Select>
          <Select aria-label={t("audit.severity")} value={severity} onChange={(e) => set("severity", e.target.value)}>
            <option value="">{t("audit.anySeverity")}</option>
            {["info", "notice", "warning", "high", "critical"].map((x) => (
              <option key={x} value={x}>
                {x}
              </option>
            ))}
          </Select>
          <Select aria-label={t("audit.outcome")} value={outcome} onChange={(e) => set("outcome", e.target.value)}>
            <option value="">{t("audit.anyOutcome")}</option>
            {["success", "failure", "denied", "pending"].map((x) => (
              <option key={x} value={x}>
                {x}
              </option>
            ))}
          </Select>
          <Input className={s.qInput} type="search" value={qInput} onChange={(e) => setQInput(e.target.value)} placeholder={t("audit.searchPh")} aria-label={t("audit.search")} />
        </div>
      </div>
      {actor && (
        <div style={{ marginBottom: 12 }}>
          <Badge tone="accent" icon="user">
            {t("audit.actorFilter", { actor })}
          </Badge>{" "}
          <Button size="sm" variant="ghost" onClick={() => set("actor", "")}>
            {t("common.clear")}
          </Button>
        </div>
      )}
      <div className={s.grid}>
        <Card className={s.stream}>
          <div className={s.streamH}>
            <Dot tone="ok" breathe />
            {filtered ? t("audit.streamingFiltered") : t("audit.streaming")}
            <span className="grow" />
            <span className="num">{total !== undefined ? t("audit.count", { n: rows.length, total: sep(total) }) : ""}</span>
          </div>
          {list.isPending ? (
            <div style={{ padding: 12 }}>
              <SkeletonRows rows={8} h={38} />
            </div>
          ) : list.isError ? (
            <div style={{ padding: 16 }}>
              <Notice tone="err">{list.error.message}</Notice>
            </div>
          ) : rows.length === 0 ? (
            <Empty title={t("audit.emptyTitle")} icon="list">
              {filtered ? t("audit.emptyFiltered") : t("audit.emptyBody")}
            </Empty>
          ) : (
            <div role="listbox" aria-label={t("audit.events")}>
              {rows.map((e, i) => (
                <EventRow key={e.seq} e={e} t={t} selected={selected === e.seq} isNew={e.seq === newSeq} gap={!filtered && i > 0 && rows[i - 1]!.seq - e.seq > 1} onOpen={() => open(e.seq)} />
              ))}
              {list.hasNextPage && (
                <div className={s.moreRow}>
                  <Button onClick={() => list.fetchNextPage()} busy={list.isFetchingNextPage}>
                    {t("common.loadMore")}
                  </Button>
                </div>
              )}
            </div>
          )}
        </Card>
        {!narrow && (
          <Card as="aside" className={s.detail} aria-label={t("audit.detail")}>
            {selected ? <EventDetail seq={selected} onJump={open} /> : <Placeholder t={t} />}
          </Card>
        )}
      </div>
      {narrow && selected && (
        <Drawer title={`${t("audit.event")} ${fseq(selected)}`} onClose={close}>
          <EventDetail seq={selected} onJump={open} bare />
        </Drawer>
      )}
      {exportOpen && <ExportDialog onClose={() => setExportOpen(false)} />}
    </>
  );
}

function Placeholder({ t }: { t: TFunc }) {
  return (
    <div className={s.placeholder}>
      <Icon name="link" size={22} className="subtle" />
      <b style={{ color: "var(--fg)" }}>{t("audit.pickTitle")}</b>
      <span>{t("audit.pickBody")}</span>
    </div>
  );
}

function EventRow({ e, t, selected, isNew, gap, onOpen }: { e: AuditEvent; t: TFunc; selected: boolean; isNew: boolean; gap: boolean; onOpen: () => void }) {
  const tone = eventTone(e);
  const c = categoryOf(e.type);
  const actor = e.actor.kind === "system" ? <span className="subtle">{t("common.system")}</span> : e.actor.kind === "anonymous" ? <span className="subtle">{t("common.anonymous")}</span> : <Who name={actorName(e)} />;
  return (
    <div
      className={cx(s.ev, isNew && s.new, gap && s.gap)}
      role="option"
      tabIndex={0}
      aria-selected={selected}
      data-seq={e.seq}
      onClick={onOpen}
      onKeyDown={(ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          onOpen();
        } else if (ev.key === "ArrowDown") {
          ev.preventDefault();
          (ev.currentTarget.nextElementSibling as HTMLElement | null)?.focus();
        } else if (ev.key === "ArrowUp") {
          ev.preventDefault();
          (ev.currentTarget.previousElementSibling as HTMLElement | null)?.focus();
        }
      }}
    >
      <span className={cx(s.node, s[`cat-${c}`])}>
        {isSealType(e.type) ? <Icon name="seal" /> : <i style={tone !== "default" ? { borderColor: `var(--${tone})` } : undefined} />}
      </span>
      <span className={s.seq}>{fseq(e.seq)}</span>
      <span className={s.ts}>{hms(e.ts)}</span>
      <span className={s.what}>
        <code className={tone !== "default" ? s[tone] : undefined}>{e.type}</code>
        <span>{summarize(e)}</span>
      </span>
      <span className={s.act}>{actor}</span>
    </div>
  );
}

function EventDetail({ seq, onJump, bare }: { seq: number; onJump: (s: number) => void; bare?: boolean }) {
  const t = useT();
  const ev = useQuery(q.auditEvent(seq));
  const nav = useNavigate();
  if (ev.isPending) return <div style={{ padding: 16 }}><SkeletonRows rows={6} h={30} /></div>;
  if (ev.isError)
    return (
      <div style={{ padding: 16 }}>
        <Notice tone="err" title={isApiError(ev.error, "not_found") ? t("audit.notFound", { seq: fseq(seq) }) : t("common.error")}>
          {isApiError(ev.error, "not_found") ? t("audit.notFoundBody") : ev.error.message}
        </Notice>
      </div>
    );
  const e = ev.data.event;
  const cp = ev.data.checkpoint ?? null;
  const body = (
    <div className={s.detailB} style={bare ? undefined : { padding: 16 }}>
      <Kv
        items={[
          [t("audit.time"), <span key="t" className="mono">{e.ts}</span>],
          [
            t("audit.actor"),
            <span key="a">
              {e.actor.kind === "system" ? t("audit.systemActor") : e.actor.kind === "anonymous" ? t("common.anonymous") : actorName(e)}
              {e.actor.auth && <span className="subtle"> · {e.actor.auth}</span>}
              {e.actor.ip && <span className="subtle mono"> · {e.actor.ip}</span>}
              {e.actor.name && e.actor.kind === "user" && (
                <>
                  {" "}
                  <Link to={`/audit?actor=${encodeURIComponent(e.actor.name)}`}>{t("audit.allByActor")}</Link>
                </>
              )}
            </span>,
          ],
          ...(e.subject ? [[t("audit.subject"), <span key="s"><code>{e.subject.login ? `${e.subject.login}@` : ""}{e.subject.name || e.subject.id}</code> <span className="subtle">{e.subject.kind}</span></span>] as [string, React.ReactNode]] : []),
          ...(e.session ? [[t("audit.session"), <Link key="se" to={`/sessions/${e.session}`}><code>{e.session}</code></Link>] as [string, React.ReactNode]] : []),
          [
            t("audit.result"),
            <span key="r" className="row">
              {e.outcome && <Badge tone={e.outcome === "success" ? "ok" : e.outcome === "pending" ? "warn" : "err"}>{e.outcome}</Badge>}
              <Badge tone={e.severity === "critical" || e.severity === "high" ? "err" : e.severity === "warning" ? "warn" : "default"}>{e.severity}</Badge>
            </span>,
          ],
        ]}
      />
      <div className={s.sec}>
        <div className="label">{t("audit.position")}</div>
        <div className={s.chainpos}>
          <span className={s.lk}>
            <Icon name="link" />
          </span>
          <div className={s.lab}>
            <small>
              {t("audit.previous")} ·{" "}
              {e.seq > 1 ? (
                <a href={`/audit/${e.seq - 1}`} onClick={(x) => { x.preventDefault(); onJump(e.seq - 1); }}>
                  {fseq(e.seq - 1)}
                </a>
              ) : (
                t("audit.genesis")
              )}
            </small>
            <HashChip value={e.prev} prefix="PREV" />
          </div>
          <span className={cx(s.lk, s.me)}>
            <Icon name="link" />
          </span>
          <div className={s.lab}>
            <small>{t("audit.thisEvent", { seq: fseq(e.seq) })}</small>
            <HashChip value={e.hash} prefix="HASH" />
          </div>
          <span className={cx(s.lk, s.seal)}>
            <Icon name="seal" />
          </span>
          <div className={s.lab}>
            <small>{t("audit.sealEpoch", { epoch: sep(e.epoch) })}</small>
            <HashChip value={e.seal} prefix="SEAL" />
          </div>
          <span className={cx(s.lk, s.seal)}>
            <Icon name="seal" />
          </span>
          <div className={s.lab}>
            <small>{cp ? t("audit.signedBy") : t("audit.nextCheckpoint")}</small>
            {cp ? (
              <Badge tone="seal" icon="seal">
                {fseq(cp.seq)} · {cp.key_id || "Ed25519"} · {hms(cp.ts)}
              </Badge>
            ) : (
              <Badge icon="clock">{t("audit.notSignedYet")}</Badge>
            )}
          </div>
        </div>
      </div>
      {e.data && Object.keys(e.data).length > 0 && (
        <div className={s.sec}>
          <div className="label">{t("audit.data")}</div>
          <JsonView value={e.data} />
        </div>
      )}
      <VerifyInclusion e={e} cp={cp} />
      {e.session && (
        <Button icon="rec" onClick={() => nav(`/sessions/${e.session}`)}>
          {t("audit.openSession")}
        </Button>
      )}
    </div>
  );
  if (bare) return body;
  return (
    <>
      <CardHeader
        title={
          <span style={{ display: "grid", gap: 3 }}>
            <span className="label">
              {t("audit.event")} {fseq(e.seq)}
            </span>
            <span className="mono" style={{ fontWeight: 500 }}>{e.type}</span>
          </span>
        }
      />
      {body}
    </>
  );
}

/** Explains what proves this event: link to the previous hash, checkpoint signature, verifier coverage, sinks. */
function VerifyInclusion({ e, cp }: { e: AuditEvent; cp: Checkpoint | null }) {
  const t = useT();
  const [steps, setSteps] = useState<Step[] | null>(null);
  const [busy, setBusy] = useState(false);
  const integrity = useQuery(q.integrity());
  useEffect(() => setSteps(null), [e.seq]);
  const run = async () => {
    setBusy(true);
    const out: Step[] = [];
    try {
      if (e.seq > 1) {
        try {
          const { event: prev } = await api.get<AuditEventDetail>(`${V1}/audit/events/${e.seq - 1}`);
          out.push(prev.hash === e.prev ? { state: "ok", title: t("audit.v.linked"), detail: t("audit.v.linkedSub", { seq: fseq(e.seq - 1) }) } : { state: "fail", title: t("audit.v.unlinked"), detail: t("audit.v.unlinkedSub", { seq: fseq(e.seq - 1) }) });
        } catch (x) {
          out.push(isApiError(x, "not_found") ? { state: "warn", title: t("audit.v.pruned"), detail: t("audit.v.prunedSub") } : { state: "warn", title: t("audit.v.prevUnavailable") });
        }
      } else out.push({ state: "ok", title: t("audit.v.genesis") });
      const lv = integrity.data?.last_verify;
      if (lv && lv.to >= e.seq && lv.from <= e.seq) out.push(lv.ok ? { state: "ok", title: t("audit.v.verifier"), detail: t("audit.v.verifierSub", { from: fseq(lv.from), to: fseq(lv.to), at: hms(lv.at) }) } : { state: "fail", title: t("audit.v.verifierBroken"), detail: lv.error });
      else out.push({ state: "warn", title: t("audit.v.verifierPending"), detail: t("audit.v.verifierPendingSub") });
      if (cp) out.push({ state: "seal", title: t("audit.v.checkpoint", { seq: fseq(cp.seq) }), detail: `${cp.key_id || "Ed25519"} · ${fullTime(cp.ts)}${cp.tsa ? " · TSA " + fullTime(cp.tsa.time) : ""}` });
      else out.push({ state: "warn", title: t("audit.v.unsigned"), detail: t("audit.v.unsignedSub") });
      const delivered = Object.entries(cp?.delivered ?? {});
      if (delivered.length)
        out.push({
          state: delivered.every(([, ok]) => ok) ? "ok" : "warn",
          title: t("audit.v.sinks"),
          list: delivered.map(([k, ok]) => ({ state: ok ? "ok" : "warn", text: `${k}: ${ok ? t("audit.v.delivered") : t("audit.v.pending")}` })),
        });
      else out.push({ state: "skip", title: t("audit.v.noSinks") });
      setSteps(out);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className={s.sec}>
      <Button icon="link" onClick={run} busy={busy}>
        {t("audit.verifyInclusion")}
      </Button>
      {steps && <ExplainPath steps={steps} stagger={180} mono />}
    </div>
  );
}

function ExportDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const today = new Date();
  const iso = (d: Date) => d.toISOString().slice(0, 16);
  const [from, setFrom] = useState(iso(new Date(today.getTime() - 7 * 86400_000)));
  const [to, setTo] = useState(iso(today));
  const [rec, setRec] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const run = async () => {
    setBusy(true);
    setErr("");
    try {
      const res = await api.post<Response>(`${V1}/audit/export`, { from: new Date(from + ":00Z").toISOString(), to: new Date(to + ":00Z").toISOString(), include_recordings: rec }, { raw: true });
      await saveResponse(res, `ferret-audit-${from.slice(0, 10)}_${to.slice(0, 10)}.tar`);
      onClose();
    } catch (x) {
      setErr(isApiError(x) ? x.message : t("common.error"));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog
      title={t("audit.exportTitle")}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="primary" icon="download" busy={busy} onClick={run}>
            {t("audit.exportRun")}
          </Button>
        </>
      }
    >
      <p>{t("audit.exportBody")}</p>
      {err && <Notice tone="err">{err}</Notice>}
      <div className="row" style={{ alignItems: "flex-start" }}>
        <LabeledInput label={t("audit.fromUtc")} type="datetime-local" value={from} onChange={(e) => setFrom(e.target.value)} />
        <LabeledInput label={t("audit.toUtc")} type="datetime-local" value={to} onChange={(e) => setTo(e.target.value)} />
      </div>
      <Checkbox checked={rec} onChange={setRec}>
        {t("audit.includeRecordings")}
      </Checkbox>
      <Field label={t("audit.verifyOffline")}>
        <code className="small">ferret audit verify ferret-audit.tar</code>
      </Field>
      <Notice tone="seal" icon="seal">
        {t("audit.exportSigned")}
      </Notice>
    </Dialog>
  );
}
