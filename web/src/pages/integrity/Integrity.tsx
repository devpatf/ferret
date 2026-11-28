import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./integrity.module.css";
import { usePageTitle } from "../../app/title";
import { useSession } from "../../app/session";
import { api, isApiError } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { Checkpoint, IntegrityStatus, SinkStatus, VerifyResult } from "../../api/types";
import { useT, type TFunc } from "../../i18n";
import { Badge, Button, Card, CardBody, CommandChip, Dot, Empty, HashChip, Icon, Kv, Notice, PageHeader, SectionHeader, Segmented, Skeleton, cx, toast } from "../../ui";
import { clock, fullTime, hms, humanDuration, relative, sep, seq as fseq, ymd } from "../../lib/fmt";
import { reducedMotion, useNow } from "../../lib/hooks";

interface Cell {
  from: number;
  to: number;
  cp?: Checkpoint;
  open?: boolean;
}

type CellState = "ok" | "bad" | "after" | "pend" | "plain";

export default function Integrity() {
  const t = useT();
  usePageTitle(t("nav.integrity"));
  const { auditor } = useSession();
  const st = useQuery(q.integrity());
  const cps = useQuery(q.checkpoints());
  const qc = useQueryClient();
  const nav = useNavigate();
  const [full, setFull] = useState<"tail" | "full">("tail");
  const [scan, setScan] = useState<number | null>(null);
  const [result, setResult] = useState<VerifyResult | null>(null);
  const verifying = scan !== null;

  const cells = useMemo<Cell[]>(() => {
    const list = [...(cps.data ?? [])].sort((a, b) => a.seq - b.seq).slice(-48);
    const out: Cell[] = [];
    let prev = list.length ? Math.max(st.data?.oldest_seq ?? 1, list[0]!.seq - 99) - 1 : (st.data?.oldest_seq ?? 1) - 1;
    for (const cp of list) {
      out.push({ from: prev + 1, to: cp.seq, cp });
      prev = cp.seq;
    }
    if (st.data && st.data.head.seq > prev) out.push({ from: prev + 1, to: st.data.head.seq, open: true });
    return out;
  }, [cps.data, st.data]);

  const lv = result ?? st.data?.last_verify ?? null;
  const broken = !!st.data?.broken || (lv ? !lv.ok : false);
  const brokenAt = lv?.broken_at ?? (broken ? lv?.to : undefined);

  const cellState = (c: Cell, i: number): CellState => {
    if (scan !== null) {
      if (i < scan) return "ok";
      return c.open ? "pend" : "plain";
    }
    if (brokenAt && broken) {
      if (brokenAt >= c.from && brokenAt <= c.to) return "bad";
      if (c.from > brokenAt) return c.open ? "pend" : "after";
      return "ok"; // links before the break were recomputed and matched
    }
    if (c.open) return "pend";
    if (lv && lv.ok && c.to <= lv.to) return "ok";
    return "plain";
  };

  const runVerify = async () => {
    if (verifying) return;
    const step = reducedMotion() ? 0 : 28;
    setResult(null);
    setScan(0);
    const started = performance.now();
    let res: VerifyResult | null = null;
    let err: unknown = null;
    const req = api
      .post<VerifyResult>(`${V1}/integrity/verify`, { full: full === "full" })
      .then((r) => (res = r))
      .catch((e) => (err = e));
    // the light walks over the strip; it stops at a break once the result is known
    const stopIdx = () => {
      if (!res || res.ok) return cells.length;
      const r = res as VerifyResult;
      const at = r.broken_at ?? r.to;
      const k = cells.findIndex((c) => at >= c.from && at <= c.to);
      return k < 0 ? cells.length : k;
    };
    await new Promise<void>((resolve) => {
      let i = 0;
      const tick = () => {
        const limit = stopIdx();
        if (i < Math.min(limit, cells.length)) {
          i++;
          setScan(i);
          window.setTimeout(tick, step);
        } else if (res || err) resolve();
        else window.setTimeout(tick, 120);
      };
      tick();
    });
    await req;
    setScan(null);
    if (err) {
      toast(isApiError(err) ? err.message : t("common.error"), { icon: "x", tone: "err" });
      return;
    }
    const r = res as unknown as VerifyResult;
    setResult(r);
    void qc.invalidateQueries({ queryKey: ["integrity"] });
    const took = Math.max(r.took_ns / 1e9, (performance.now() - started) / 1000);
    if (r.ok) toast(t("integrity.verifiedToast", { n: sep(r.checked), took: humanDuration(took) }), { icon: "link" });
    else toast(t("integrity.brokenToast", { seq: fseq(r.broken_at ?? r.to) }), { icon: "broken", tone: "err", ms: 6000 });
  };

  if (st.isPending)
    return (
      <>
        <PageHeader title={t("nav.integrity")} description={t("integrity.lead")} />
        <Skeleton h={140} r={10} />
        <div className={s.facts}>
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} h={110} r={10} />
          ))}
        </div>
      </>
    );
  if (st.isError)
    return (
      <Card>
        <Empty title={t("common.errorLoad")} icon="broken">
          {st.error.message}
        </Empty>
      </Card>
    );
  const d = st.data;
  const lastCell = cells.length - 1;
  const lightLeft = scan !== null && cells.length ? `${(Math.min(scan, cells.length) / cells.length) * 100}%` : undefined;

  return (
    <>
      <PageHeader
        title={t("nav.integrity")}
        description={t("integrity.lead")}
        actions={
          auditor ? (
            <div className={s.verifyOpts}>
              <Segmented label={t("integrity.scope")} value={full} onChange={setFull} options={[{ value: "tail", label: t("integrity.tail") }, { value: "full", label: t("integrity.full") }]} />
              <Button variant="primary" icon="link" onClick={runVerify} busy={verifying}>
                {t("integrity.verifyNow")}
              </Button>
            </div>
          ) : (
            <span className="subtle small">{t("integrity.auditorVerifies")}</span>
          )
        }
      />
      <Hero d={d} lv={lv} broken={broken} brokenAt={brokenAt} t={t} />
      <div className={s.facts}>
        <Card className={s.fact}>
          <span className="label">{t("integrity.head")}</span>
          <span className={s.v}>{fseq(d.head.seq)}</span>
          <HashChip value={d.head.hash} />
          <small>{t("integrity.appended", { time: hms(d.head.ts), rel: relative(d.head.ts) })}</small>
        </Card>
        <Card className={s.fact}>
          <span className="label">{t("integrity.lastCheckpoint")}</span>
          {d.last_checkpoint ? (
            <>
              <span className={s.v}>
                <Icon name="seal" />
                {fseq(d.last_checkpoint.seq)}
              </span>
              <HashChip value={d.last_checkpoint.signature} prefix="SIG" />
              <small>
                Ed25519 · {d.last_checkpoint.key_id} · {hms(d.last_checkpoint.ts)}
                {d.last_checkpoint.tsa && ` · TSA ${hms(d.last_checkpoint.tsa.time)}`}
              </small>
            </>
          ) : (
            <small>{t("integrity.noCheckpoint")}</small>
          )}
        </Card>
        <EpochFact d={d} t={t} />
        <Card className={s.fact}>
          <span className="label">{t("integrity.verifier")}</span>
          <span className={s.v}>
            {verifying ? (
              <Badge tone="accent" icon="link">{t("integrity.running")}</Badge>
            ) : broken ? (
              <Badge tone="err" icon="broken">{t("integrity.mismatch")}</Badge>
            ) : lv ? (
              <Badge tone="ok" icon="check">{t("integrity.passing")}</Badge>
            ) : (
              <Badge icon="clock">{t("integrity.notRun")}</Badge>
            )}
          </span>
          <small>{lv ? t("integrity.lastPass", { time: hms(lv.at), from: fseq(lv.from), to: fseq(lv.to), kind: lv.full ? t("integrity.fullLower") : t("integrity.tailLower") }) : t("integrity.noPass")}</small>
        </Card>
      </div>
      <SectionHeader title={t("integrity.chain")} sub={t("integrity.chainSub", { n: Math.max(0, cells.length - 1) })} />
      <Card>
        <CardBody className={s.stripB}>
          {cells.length === 0 ? (
            <span className="muted">{t("integrity.noCells")}</span>
          ) : (
            <div className={s.strip} style={{ ["--n" as string]: cells.length }} role="list" aria-label={t("integrity.chain")}>
              {cells.map((c, i) => {
                const state = cellState(c, i);
                return (
                  <button
                    key={c.from}
                    type="button"
                    role="listitem"
                    className={cx(s.cell, state !== "plain" && s[state], scan !== null && i === scan - 1 && s.scan, scan !== null && i === scan - 1 && c.cp && s.stamp, cells.length - i > 25 && s.hideNarrow)}
                    title={`${fseq(c.from)}–${fseq(c.to)} · ${c.open ? t("integrity.open") : t("integrity.signed")}`}
                    aria-label={`${fseq(c.from)}–${fseq(c.to)} · ${t(`integrity.cell.${state}`)}`}
                    onClick={() => nav(`/audit/${c.to}`)}
                  />
                );
              })}
              {lightLeft && <span className={s.light} style={{ left: lightLeft }} aria-hidden="true" />}
            </div>
          )}
          {cells.length > 0 && (
            <div className={s.axis}>
              <span>{fseq(cells[0]!.from)}</span>
              {d.last_checkpoint && (
                <span>
                  <b>✦ {fseq(d.last_checkpoint.seq)}</b> {t("integrity.lastSigned")}
                </span>
              )}
              <span>
                {t("integrity.headAt")} {fseq(cells[lastCell]!.to)}
              </span>
            </div>
          )}
          <div className={s.legend}>
            <span><i className={s.lOk} />{t("integrity.cell.ok")}</span>
            <span><i className={s.lPend} />{t("integrity.cell.pend")}</span>
            <span><i className={s.lBad} />{t("integrity.cell.bad")}</span>
            <span><i className={s.lAfter} />{t("integrity.cell.after")}</span>
          </div>
        </CardBody>
      </Card>
      {broken && <BreakSection d={d} lv={lv} brokenAt={brokenAt} t={t} />}
      <SectionHeader title={t("integrity.sinks")} sub={t("integrity.sinksSub")}>
        {!d.delivery_healthy && <Badge tone="warn" icon="clock">{t("integrity.deliveryUnhealthy")}</Badge>}
      </SectionHeader>
      {(d.sinks ?? []).length === 0 ? (
        <Card>
          <Empty title={t("integrity.noSinks")} icon="layers">
            {t("integrity.noSinksBody")}
          </Empty>
        </Card>
      ) : (
        <div className={s.sinks}>
          {(d.sinks ?? []).map((x) => (
            <SinkCard key={x.id} s={x} cps={cps.data ?? []} t={t} />
          ))}
        </div>
      )}
      <SectionHeader title={t("integrity.keys")} />
      <div className={s.two}>
        <Card>
          <CardBody>
            <Kv
              items={[
                [t("integrity.signingKey"), <HashChip key="k" value={d.signing_key} prefix="ED25519" />],
                [t("integrity.sealFp"), <HashChip key="s" value={d.seal_fingerprint} prefix="K0" />],
                [t("integrity.events"), <span key="e" className="num">{t("integrity.eventsVal", { total: sep(d.events_total), oldest: fseq(d.oldest_seq) })}</span>],
              ]}
            />
          </CardBody>
        </Card>
        <Card>
          <CardBody>
            <Kv
              items={[
                [t("integrity.onBreak"), t("integrity.onBreakVal")],
                [t("integrity.recordings"), t("integrity.recordingsVal")],
                [t("integrity.offline"), <CommandChip key="c" command="ferret audit verify ferret-audit.tar" />],
              ]}
            />
          </CardBody>
        </Card>
      </div>
    </>
  );
}

function Hero({ d, lv, broken, brokenAt, t }: { d: IntegrityStatus; lv: VerifyResult | null; broken: boolean; brokenAt?: number; t: TFunc }) {
  return (
    <Card className={cx(s.hero, broken && s.bad)}>
      <div className={s.emblem}>
        <svg className={s.ring} viewBox="0 0 92 92" aria-hidden="true">
          <g className={broken ? undefined : s.ringSpin}>
            <circle cx="46" cy="46" r="42" fill="none" stroke="currentColor" strokeWidth="2" strokeDasharray="6 5" opacity={broken ? 0.5 : 0.45} />
          </g>
          {!broken && <circle cx="46" cy="46" r="34" fill="none" stroke="currentColor" strokeWidth="1" opacity=".25" />}
        </svg>
        <Icon name={broken ? "broken" : "link"} />
      </div>
      <div>
        {broken ? (
          <>
            <div className="label err-fg">{lv ? t("integrity.alertSince", { time: fullTime(lv.at) }) : t("integrity.alert")}</div>
            <h1>{brokenAt ? t("integrity.brokenAt", { seq: fseq(brokenAt) }) : t("integrity.brokenTitle")}</h1>
            <p>{t("integrity.brokenBody", { seq: brokenAt ? fseq(brokenAt) : "" })}</p>
          </>
        ) : (
          <>
            <div className="label ok-fg">{t("integrity.continuous")}</div>
            <h1>{t("integrity.intact")}</h1>
            <p>
              {t("integrity.intactBody", { n: sep(d.events_total), since: d.oldest_seq > 1 ? fseq(d.oldest_seq) : t("integrity.genesis") })}{" "}
              {lv && t("integrity.lastFull", { kind: lv.full ? t("integrity.fullLower") : t("integrity.tailLower"), date: ymd(lv.at), time: hms(lv.at).slice(0, 5), took: humanDuration(lv.took_ns / 1e9) })}
            </p>
          </>
        )}
      </div>
    </Card>
  );
}

function EpochFact({ d, t }: { d: IntegrityStatus; t: TFunc }) {
  const now = useNow();
  const next = new Date(d.next_epoch_at).getTime();
  const left = Math.max(0, (next - now) / 1000);
  // The period is not part of IntegrityStatus; seal epochs default to 15 min.
  const period = Math.max(900, Math.ceil(left / 900) * 900);
  const frac = 1 - left / period;
  const [turn, setTurn] = useState(0);
  const qc = useQueryClient();
  const due = left <= 0;
  useEffect(() => {
    if (due) void qc.invalidateQueries({ queryKey: ["integrity"] });
  }, [due, qc]);
  const prevEpoch = useRef(d.seal_epoch);
  useEffect(() => {
    if (d.seal_epoch !== prevEpoch.current) {
      prevEpoch.current = d.seal_epoch;
      setTurn((x) => x + 1);
    }
  }, [d.seal_epoch]);
  const C = 100.5;
  return (
    <Card className={s.fact}>
      <span className="label">{t("integrity.sealEpoch")}</span>
      <div className={s.epoch}>
        <svg viewBox="0 0 40 40" aria-hidden="true">
          <circle className={s.bgc} cx="20" cy="20" r="16" />
          <circle className={s.fgc} cx="20" cy="20" r="16" strokeDasharray={C} strokeDashoffset={C * (1 - frac)} />
        </svg>
        <div>
          <span className={s.v}>
            <span key={turn} className={cx(s.epochNum, turn > 0 && s.turn)}>{sep(d.seal_epoch)}</span>
          </span>
          <small>
            {t("integrity.nextKey")} <b className="num">{clock(left)}</b>
          </small>
        </div>
      </div>
      <small>{t("integrity.fss")}</small>
    </Card>
  );
}

function BreakSection({ d, lv, brokenAt, t }: { d: IntegrityStatus; lv: VerifyResult | null; brokenAt?: number; t: TFunc }) {
  const { auditor } = useSession();
  const nav = useNavigate();
  const covering = d.last_checkpoint;
  return (
    <>
      <SectionHeader title={<span className="err-fg">{t("integrity.whatChanged")}</span>} />
      <Card>
        <CardBody className={s.break}>
          <Kv
            items={[
              [t("integrity.breakAt"), brokenAt ? <Link key="b" to={`/audit/${brokenAt}`}>{t("audit.event")} {fseq(brokenAt)}</Link> : "—"],
              [t("integrity.breakError"), <code key="e">{lv?.error || "—"}</code>],
              [t("integrity.breakRange"), lv ? `${fseq(lv.from)}–${fseq(lv.to)} · ${t("integrity.checkedN", { n: sep(lv.checked) })}` : "—"],
              [t("integrity.breakCheckpoint"), covering ? <Badge key="c" tone="seal" icon="seal">{fseq(covering.seq)} · {covering.key_id}</Badge> : "—"],
            ]}
          />
          <Notice tone="err" icon="broken">
            {t("integrity.breakHelp")}
          </Notice>
          <CommandChip command={`ferret audit verify --from ${brokenAt ?? 1} --sink <sink-id>`} />
          {auditor && (
            <div className="row">
              <Button icon="list" onClick={() => nav(brokenAt ? `/audit/${brokenAt}` : "/audit")}>
                {t("integrity.openEvent")}
              </Button>
              <Button icon="download" onClick={() => nav("/audit?export=1")}>
                {t("integrity.exportEvidence")}
              </Button>
            </div>
          )}
        </CardBody>
      </Card>
    </>
  );
}

function SinkCard({ s: x, cps, t }: { s: SinkStatus; cps: Checkpoint[]; t: TFunc }) {
  const tone = !x.enabled ? undefined : !x.healthy ? (x.last_error ? "err" : "warn") : "ok";
  const note = !x.enabled ? t("integrity.sinkDisabled") : !x.healthy ? (x.last_error ? t("integrity.sinkFailing") : t("integrity.sinkLagging")) : t("integrity.sinkDelivering");
  const recent = [...cps].sort((a, b) => a.seq - b.seq).slice(-40);
  const detail = Object.entries(x.detail ?? {});
  return (
    <Card className={s.sink}>
      <div className={s.sh}>
        <Dot tone={tone} />
        <h3>{x.name || x.id}</h3>
        <Badge tone={tone}>{note}</Badge>
      </div>
      <Kv
        items={[
          [t("integrity.kind"), <span key="k">{x.kind}{x.required && <> · <b>{t("integrity.required")}</b></>}</span>],
          [t("integrity.lag"), <span key="l" className="num">{t("integrity.lagVal", { n: sep(x.lag_events), s: humanDuration(x.lag_seconds) })}</span>],
          [t("integrity.lastDelivery"), x.last_delivery ? `${hms(x.last_delivery)} UTC · ${relative(x.last_delivery)}` : t("common.never")],
          ...detail.slice(0, 3).map(([k, v]) => [k, <span key={k} className="mono small">{String(v)}</span>] as [string, React.ReactNode]),
          ...(x.last_error ? [[t("integrity.lastError"), <span key="e" className="err-fg small">{x.last_error}</span>] as [string, React.ReactNode]] : []),
        ]}
      />
      {recent.length > 0 && (
        <div className={s.ticks} style={{ ["--n" as string]: recent.length }} aria-label={t("integrity.deliveries", { n: recent.length })} role="img">
          {recent.map((c) => {
            const v = c.delivered?.[x.id];
            return <i key={c.seq} className={v === undefined ? s.n : v ? undefined : s.w} title={`${fseq(c.seq)} · ${v ? t("audit.v.delivered") : t("audit.v.pending")}`} />;
          })}
        </div>
      )}
    </Card>
  );
}
