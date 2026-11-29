import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import s from "./sessions.module.css";
import { usePageTitle } from "../../app/title";
import { useSession } from "../../app/session";
import { api, isApiError, saveResponse, wsUrl } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { RecordingVerify, SessionDetail as Detail } from "../../api/types";
import { useT, type TFunc } from "../../i18n";
import { Button, Card, CardBody, CardHeader, Empty, HashChip, Icon, Input, IntegrityBadge, Kv, Notice, PageHeader, Rec, SectionHeader, Skeleton, Who, cx } from "../../ui";
import { Player, type PlayerHandle } from "../../player/Player";
import { parseCast, parseMarkers, type Cast, type Marker } from "../../player/cast";
import { XTerm, type XTermHandle } from "../../term/XTerm";
import { bytes, clock, fullTime, hms, humanDuration, seq as fseq } from "../../lib/fmt";
import { useDebounced, useNow } from "../../lib/hooks";
import { TerminateDialog, Highlight } from "./Sessions";
import { durationOf, kindStyle, markerText, viaLabel } from "./common";

export default function SessionDetail() {
  const t = useT();
  const { id = "" } = useParams();
  usePageTitle(t("nav.sessions"), id);
  const detail = useQuery({ ...q.session(id), refetchInterval: (qq) => (qq.state.data?.live ? 15_000 : false) });
  if (detail.isPending)
    return (
      <div className="stack">
        <Skeleton w={260} h={28} />
        <Skeleton w="50%" h={14} />
        <Skeleton h={440} r={12} />
      </div>
    );
  if (detail.isError)
    return (
      <Card>
        <Empty title={isApiError(detail.error, "not_found") ? t("session.notFound") : t("common.error")} icon="rec">
          {detail.error.message}
        </Empty>
      </Card>
    );
  return <DetailView d={detail.data} />;
}

function DetailView({ d }: { d: Detail }) {
  const t = useT();
  const { admin } = useSession();
  const [params] = useSearchParams();
  const ss = d.session;
  const live = d.live;
  const [kill, setKill] = useState(false);
  const now = useNow();
  const what = `${ss.login}@${ss.target_name}`;
  const desc = live
    ? t("session.liveSince", { time: hms(ss.started_at), dur: humanDuration(durationOf(ss, now)) })
    : ss.ended_at
      ? t("session.endedAfter", { time: hms(ss.ended_at), dur: humanDuration(durationOf(ss)), reason: ss.end_reason ? ` (${ss.end_reason})` : "" })
      : "";

  return (
    <>
      <PageHeader
        crumbs={
          <>
            <Link to="/sessions">{t("nav.sessions")}</Link> / {ss.id}
          </>
        }
        title={
          <>
            <span className="mono" style={{ fontWeight: 500 }}>{what}</span> <span className="muted" style={{ fontWeight: 400 }}>{t("session.by", { user: ss.user_name })}</span>
          </>
        }
        description={desc}
        actions={
          <>
            {!live && d.recording && <VerifyBadge id={ss.id} t={t} />}
            {live && <Rec>LIVE</Rec>}
            {!live && d.recording && (
              <Button icon="download" onClick={async () => saveResponse(await api.get<Response>(`${V1}/sessions/${ss.id}/recording`, undefined, { raw: true }), `${ss.id}.cast`)}>
                {t("session.export")}
              </Button>
            )}
            {live && admin && (
              <Button variant="danger" icon="stop" onClick={() => setKill(true)}>
                {t("sessions.terminate")}
              </Button>
            )}
          </>
        }
      />
      {live && d.can_view_recording !== false ? <LiveView id={ss.id} what={what} /> : d.recording ? <Recording d={d} initialT={Number(params.get("t")) || undefined} initialQ={params.get("q") ?? ""} /> : ss.recording_id ? (
        // the server omits the recording info when the caller's role may not view it
        <Card>
          <Empty title={t("session.recordingHidden")} icon="lock">
            {t("session.recordingForbidden")}
          </Empty>
        </Card>
      ) : (
        <Card>
          <Empty title={t("session.noRecording")} icon="file">
            {t("session.noRecordingBody")}
          </Empty>
        </Card>
      )}
      <SectionHeader title={t("session.details")} />
      <Card>
        <CardBody>
          <Kv
            four
            items={[
              [t("sessions.user"), <Who key="u" name={ss.user_name} />],
              [t("sessions.source"), <span key="s"><code>{ss.client_ip}</code> · {ss.client_version || "—"} · {viaLabel(ss.via, t)}</span>],
              [t("session.policy"), <code key="p">{ss.policy || "—"}</code>],
              [t("session.target"), <code key="t">{ss.target_name}</code>],
              [t("sessions.started"), <span key="st" className="num">{fullTime(ss.started_at)}</span>],
              [t("session.ended"), <span key="en" className="num">{ss.ended_at ? fullTime(ss.ended_at) : live ? t("session.running") : "—"}</span>],
              [t("session.endReason"), ss.end_reason || "—"],
              [t("session.recordingId"), ss.recording_id ? <code key="r">{ss.recording_id}</code> : "—"],
            ]}
          />
        </CardBody>
      </Card>
      {kill && <TerminateDialog s={ss} onClose={() => setKill(false)} />}
    </>
  );
}

function VerifyBadge({ id, t }: { id: string; t: TFunc }) {
  const v = useQuery(q.recordingVerify(id));
  if (v.isPending) return <IntegrityBadge state="unknown">{t("session.verifying")}</IntegrityBadge>;
  if (v.isError) return <IntegrityBadge state="unknown">{t("session.verifyUnavailable")}</IntegrityBadge>;
  return <VerifyState v={v.data} t={t} />;
}

function VerifyState({ v, t }: { v: RecordingVerify; t: TFunc }) {
  // Only "failed" means tampering; a running/crashed recording is "partial" and one without an
  // anchoring audit event is "unverified" (the manifest alone is never trusted).
  if (v.status === "partial")
    return <IntegrityBadge state="pending">{v.anchor_seq ? t("session.verifyPartialAt", { seq: fseq(v.anchor_seq) }) : t("session.verifyPartial")}</IntegrityBadge>;
  if (v.status === "unverified") return <IntegrityBadge state="unknown">{t("session.verifyUnanchored")}</IntegrityBadge>;
  if (!v.ok) return <IntegrityBadge state="broken">{t("session.verifyBroken")}</IntegrityBadge>;
  if (v.sealed_seq) return <IntegrityBadge state="sealed">{t("session.sealedAt", { seq: fseq(v.sealed_seq) })}</IntegrityBadge>;
  return <IntegrityBadge state="verified">{t("session.verifiedChunks", { n: v.chunks })}</IntegrityBadge>;
}

function Recording({ d, initialT, initialQ }: { d: Detail; initialT?: number; initialQ: string }) {
  const t = useT();
  const id = d.session.id;
  const player = useRef<PlayerHandle>(null);
  const [cast, setCast] = useState<Cast | null>(null);
  const [castErr, setCastErr] = useState("");
  const [markers, setMarkers] = useState<Marker[]>([]);
  const [cur, setCur] = useState(0);
  const [query, setQuery] = useState(initialQ);
  const dq = useDebounced(query, 350);
  const search = useQuery(q.recordingSearch(dq));
  const verify = useQuery(q.recordingVerify(id));
  const hits = useMemo(() => (search.data ?? []).filter((h) => h.session_id === id), [search.data, id]);

  useEffect(() => {
    let off = false;
    (async () => {
      try {
        const res = await api.get<Response>(`${V1}/sessions/${id}/recording`, undefined, { raw: true });
        const text = await res.text();
        if (!off) setCast(parseCast(text));
      } catch (e) {
        if (!off) setCastErr(isApiError(e, "forbidden") ? t("session.recordingForbidden") : e instanceof Error ? e.message : String(e));
      }
      try {
        const res = await api.get<Response>(`${V1}/sessions/${id}/recording/events`, undefined, { raw: true });
        const text = await res.text();
        if (!off) setMarkers(parseMarkers(text, new Date(d.session.started_at).getTime()));
      } catch {
        /* events are optional */
      }
    })();
    return () => {
      off = true;
    };
  }, [id, d.session.started_at, t]);

  useEffect(() => {
    if (cast && initialT !== undefined) {
      const tm = window.setTimeout(() => player.current?.seekReal(Math.max(0, initialT - 0.5)), 60);
      return () => clearTimeout(tm);
    }
  }, [cast, initialT]);

  const pm = useMemo(() => markers.map((m) => ({ t: m.t, label: `${m.kind}${markerText(m.data) ? " · " + markerText(m.data) : ""}`, tone: kindStyle(m.kind).tone })), [markers]);
  let curIdx = -1;
  markers.forEach((m, k) => {
    if (m.t <= cur) curIdx = k;
  });
  const rec = d.recording!;

  return (
    <div className={s.grid}>
      <div>
        <Player ref={player} cast={cast} error={castErr} markers={pm} hits={hits.map((h) => h.offset)} realEnd={rec.duration || undefined} onTime={setCur} />
      </div>
      <div className={s.side}>
        <Card>
          <CardHeader title={t("session.timeline")}>
            <span className="subtle small">{t("session.clickToJump")}</span>
          </CardHeader>
          <div style={{ padding: "10px 12px 0" }}>
            <div className={s.recSearch}>
              <Input type="search" placeholder={t("session.searchPh")} aria-label={t("session.searchPh")} value={query} onChange={(e) => setQuery(e.target.value)} />
            </div>
          </div>
          {dq.length > 1 && (
            <ul className={s.evlist} aria-label={t("session.hits")}>
              {hits.length === 0 && !search.isFetching && <li className="subtle small" style={{ padding: 8 }}>{t("session.noHits")}</li>}
              {hits.map((h, i) => (
                <li key={`h${i}`}>
                  <button type="button" className={s.k0} onClick={() => player.current?.seekReal(Math.max(0, h.offset - 0.5))}>
                    <span className={s.t}>{clock(h.offset)}</span>
                    <Icon name="search" />
                    <span>
                      <small>
                        <Highlight text={h.snippet} q={dq} />
                      </small>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
          <ul className={s.evlist}>
            {markers.length === 0 && <li className="subtle small" style={{ padding: 8 }}>{t("session.noEvents")}</li>}
            {markers.map((m, k) => {
              const ks = kindStyle(m.kind);
              return (
                <li key={k}>
                  <button type="button" className={cx(s[`k${ks.tone}`], k === curIdx && s.cur)} onClick={() => player.current?.seekReal(m.t + 0.3)}>
                    <span className={s.t}>{clock(m.t)}</span>
                    <Icon name={ks.icon} />
                    <span>
                      {m.kind}
                      {markerText(m.data) && <small>{markerText(m.data)}</small>}
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        </Card>
        <Card>
          <CardHeader title={t("session.integrity")}>{verify.data ? <VerifyState v={verify.data} t={t} /> : null}</CardHeader>
          <CardBody>
            {verify.data && !verify.data.ok && (
              <div style={{ marginBottom: 12 }}>
                <Notice tone="err" title={t("session.verifyBroken")}>{verify.data.error}</Notice>
              </div>
            )}
            <Kv
              items={[
                [t("session.head"), <HashChip key="h" value={verify.data?.head || rec.head} prefix="SHA256" />],
                [t("session.chunks"), <span key="c" className="num">{verify.data?.chunks ?? rec.chunks}</span>],
                [t("session.inChain"), verify.data?.sealed_seq ? <Link key="l" to={`/audit/${verify.data.sealed_seq}`}>{t("session.sealedEvent", { seq: fseq(verify.data.sealed_seq) })}</Link> : rec.sealed ? t("session.sealedYes") : t("session.notSealed")],
                [t("session.size"), <span key="b" className="num">{bytes(rec.bytes)} · {clock(rec.duration)}</span>],
              ]}
            />
          </CardBody>
        </Card>
      </div>
    </div>
  );
}

function LiveView({ id, what }: { id: string; what: string }) {
  const t = useT();
  const xt = useRef<XTermHandle>(null);
  const [state, setState] = useState<"connecting" | "open" | "closed">("connecting");
  useEffect(() => {
    const sock = new WebSocket(wsUrl(`/api/v1/sessions/${id}/live`));
    sock.binaryType = "arraybuffer";
    sock.onopen = () => setState("open");
    sock.onclose = () => setState("closed");
    sock.onmessage = (ev) => {
      if (typeof ev.data === "string") {
        try {
          const m = JSON.parse(ev.data) as { type?: string; cols?: number; rows?: number };
          if (m.type === "resize" && m.cols && m.rows) xt.current?.resize(m.cols, m.rows);
          return;
        } catch {
          xt.current?.write(ev.data);
          return;
        }
      }
      xt.current?.write(new Uint8Array(ev.data as ArrayBuffer));
    };
    return () => sock.close(1000);
  }, [id]);
  return (
    <div className="stack">
      <Notice icon="eye">{t("session.watchNotice")}</Notice>
      <div className={s.liveBox}>
        <div className={s.liveBar}>
          {state === "open" ? <Rec /> : <span className="small">{t(`terminal.state.${state}`)}</span>}
          <code>{what}</code>
          <span className="grow" />
          <span className="small" style={{ color: "var(--term-dim)" }}>{t("session.readOnly")}</span>
        </div>
        <XTerm ref={xt} className={s.liveScreen} readOnly label={t("session.liveAria", { what })} />
      </div>
    </div>
  );
}
