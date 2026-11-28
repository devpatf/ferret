import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./sessions.module.css";
import { usePageTitle } from "../../app/title";
import { useSession } from "../../app/session";
import { api, isApiError } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { Session } from "../../api/types";
import { useT } from "../../i18n";
import { Button, Card, Dialog, Dot, Empty, Field, Input, Notice, PageHeader, Rec, SectionHeader, Segmented, SkeletonRows, TableWrap, Textarea, Who, tableCls, toast } from "../../ui";
import { clock, when } from "../../lib/fmt";
import { useDebounced, useNow } from "../../lib/hooks";
import { RecordingBadge, durationOf, viaLabel } from "./common";

export default function Sessions() {
  const t = useT();
  usePageTitle(t("nav.sessions"));
  const { admin } = useSession();
  const [params, setParams] = useSearchParams();
  const user = params.get("user") ?? "";
  const target = params.get("target") ?? "";
  const scope = (params.get("scope") as "all" | "ended") ?? "all";
  const setParam = (k: string, v: string) => {
    const n = new URLSearchParams(params);
    if (v) n.set(k, v);
    else n.delete(k);
    setParams(n, { replace: true });
  };
  const du = useDebounced(user);
  const dt = useDebounced(target);
  const live = useQuery(q.liveSessions());
  const hist = useInfiniteQuery(q.sessions({ user: du || undefined, target: dt || undefined, active: scope === "ended" ? false : undefined }));
  const [kill, setKill] = useState<Session | null>(null);
  const liveList = (live.data ?? []).filter((x) => x.live !== false && (!du || x.user_name.includes(du)) && (!dt || x.target_name.includes(dt)));
  const rows = hist.data?.pages.flatMap((p) => p.items ?? []) ?? [];
  const nav = useNavigate();

  return (
    <>
      <PageHeader title={t("nav.sessions")} description={t("sessions.lead")} />
      <div className={s.filters}>
        <Input type="search" placeholder={t("sessions.fUser")} aria-label={t("sessions.fUser")} value={user} onChange={(e) => setParam("user", e.target.value)} />
        <Input type="search" placeholder={t("sessions.fTarget")} aria-label={t("sessions.fTarget")} value={target} onChange={(e) => setParam("target", e.target.value)} />
        <Segmented label={t("sessions.scope")} value={scope} onChange={(v) => setParam("scope", v === "all" ? "" : v)} options={[{ value: "all", label: t("common.all") }, { value: "ended", label: t("sessions.endedOnly") }]} />
      </div>
      <RecordingSearch />
      {scope !== "ended" && (
        <>
          <SectionHeader lead={<Dot live />} title={t("sessions.liveNow")} sub={live.data ? t("sessions.liveSub", { n: liveList.length }) : undefined} />
          {live.isPending ? (
            <SkeletonRows rows={2} h={120} />
          ) : liveList.length === 0 ? (
            <Card>
              <Empty title={t("sessions.noLive")} icon="rec">
                {t("sessions.noLiveBody")}
              </Empty>
            </Card>
          ) : (
            <div className={s.liveGrid}>
              {liveList.map((x, i) => (
                <LiveCard key={x.id} s={x} i={i} admin={admin} onKill={() => setKill(x)} />
              ))}
            </div>
          )}
        </>
      )}
      <SectionHeader title={t("sessions.history")} sub={t("sessions.historySub")} />
      {hist.isPending ? (
        <SkeletonRows rows={6} h={40} />
      ) : hist.isError ? (
        <Notice tone="err">{hist.error.message}</Notice>
      ) : rows.length === 0 ? (
        <Card>
          <Empty title={t("sessions.noHistory")} command="ssh -J ferret.example.com root@db01">
            {t("sessions.noHistoryBody")}
          </Empty>
        </Card>
      ) : (
        <>
          <TableWrap label={t("sessions.history")}>
            <table>
              <thead>
                <tr>
                  <th>{t("sessions.session")}</th>
                  <th>{t("sessions.user")}</th>
                  <th>{t("sessions.login")}</th>
                  <th>{t("sessions.source")}</th>
                  <th>{t("sessions.started")}</th>
                  <th>{t("sessions.duration")}</th>
                  <th>{t("sessions.via")}</th>
                  <th>{t("sessions.recordingCol")}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((x) => (
                  <tr key={x.id} className={tableCls.click} tabIndex={0} onClick={() => nav(`/sessions/${x.id}`)} onKeyDown={(e) => e.key === "Enter" && nav(`/sessions/${x.id}`)}>
                    <td>
                      <Link to={`/sessions/${x.id}`} onClick={(e) => e.stopPropagation()}>
                        <code>{x.id}</code>
                      </Link>
                    </td>
                    <td>
                      <Who name={x.user_name} size="md" />
                    </td>
                    <td>
                      <code>{`${x.login}@${x.target_name}`}</code>
                    </td>
                    <td className="mono muted">{x.client_ip}</td>
                    <td className="num">{when(x.started_at)}</td>
                    <td className="num">{x.live ? <Rec>LIVE</Rec> : clock(durationOf(x))}</td>
                    <td>{viaLabel(x.via, t)}</td>
                    <td>
                      <RecordingBadge s={x} t={t} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
          {hist.hasNextPage && (
            <div className={s.more}>
              <Button onClick={() => hist.fetchNextPage()} busy={hist.isFetchingNextPage}>
                {t("common.loadMore")}
              </Button>
            </div>
          )}
        </>
      )}
      {kill && <TerminateDialog s={kill} onClose={() => setKill(null)} />}
    </>
  );
}

function LiveCard({ s: x, i, admin, onKill }: { s: Session; i: number; admin: boolean; onKill: () => void }) {
  const t = useT();
  const now = useNow();
  const nav = useNavigate();
  return (
    <Card className={s.live} style={{ animationDelay: `${i * 30}ms` }}>
      <div className={s.row1}>
        <Rec />
        <code>{`${x.login}@${x.target_name}`}</code>
        <span className={s.dur}>{clock(durationOf(x, now))}</span>
      </div>
      <div className={s.meta}>
        <Who name={x.user_name} />
        <span className="mono">{x.client_ip}</span>
        <span>{viaLabel(x.via, t)}</span>
        <span className="mono">{x.id}</span>
      </div>
      <div className={s.acts}>
        <Button size="sm" icon="eye" onClick={() => nav(`/sessions/${x.id}`)}>
          {t("sessions.watch")}
        </Button>
        {admin && (
          <Button size="sm" variant="danger" icon="stop" onClick={onKill}>
            {t("sessions.terminate")}
          </Button>
        )}
      </div>
    </Card>
  );
}

export function TerminateDialog({ s: x, onClose }: { s: Session; onClose: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const [reason, setReason] = useState("");
  const m = useMutation({
    mutationFn: () => api.post(`${V1}/sessions/${x.id}/terminate`, { reason }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["sessions"] });
      void qc.invalidateQueries({ queryKey: ["session", x.id] });
      toast(t("sessions.terminated", { id: x.id, user: x.user_name }), { icon: "stop" });
      onClose();
    },
  });
  return (
    <Dialog
      title={t("sessions.terminateTitle", { what: `${x.login}@${x.target_name}` })}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="danger-solid" icon="stop" busy={m.isPending} disabled={reason.trim().length < 3} onClick={() => m.mutate()}>
            {t("sessions.terminate")}
          </Button>
        </>
      }
    >
      <p>{t("sessions.terminateBody", { user: x.user_name })}</p>
      {m.isError && <Notice tone="err">{isApiError(m.error) ? m.error.message : t("common.error")}</Notice>}
      <Field label={t("sessions.reason")} hint={t("sessions.reasonHint")} htmlFor="kill-reason">
        <Textarea id="kill-reason" value={reason} onChange={(e) => setReason(e.target.value)} data-autofocus placeholder={t("sessions.reasonPh")} />
      </Field>
    </Dialog>
  );
}

function RecordingSearch() {
  const t = useT();
  const [qq, setQq] = useState("");
  const dq = useDebounced(qq, 350);
  const hits = useQuery(q.recordingSearch(dq));
  const nav = useNavigate();
  return (
    <div>
      <div className={s.search}>
        <Input type="search" placeholder={t("sessions.searchPh")} aria-label={t("sessions.search")} value={qq} onChange={(e) => setQq(e.target.value)} />
        {hits.isFetching && <span className="subtle small">{t("common.loading")}</span>}
        {hits.data && dq.length > 1 && <span className="subtle small">{t("sessions.hits", { n: hits.data.length })}</span>}
      </div>
      {hits.isError && dq.length > 1 && <Notice tone={isApiError(hits.error, "forbidden") ? undefined : "err"} icon="lock">{isApiError(hits.error, "forbidden") ? t("session.recordingForbidden") : hits.error.message}</Notice>}
      {hits.data && hits.data.length > 0 && dq.length > 1 && (
        <div className={s.hits}>
          {hits.data.slice(0, 20).map((h, i) => (
            <Card key={i} as="article">
              <button type="button" className={s.hit} onClick={() => nav(`/sessions/${h.session_id}?t=${h.offset}&q=${encodeURIComponent(dq)}`)}>
                <code>{h.session_id}</code>
                <pre>
                  <Highlight text={h.snippet} q={dq} />
                </pre>
                <span className="num subtle">{clock(h.offset)}</span>
              </button>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}

export function Highlight({ text, q: query }: { text: string; q: string }) {
  if (!query) return <>{text}</>;
  const parts = text.split(new RegExp(`(${query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "ig"));
  return (
    <>
      {parts.map((p, i) => (i % 2 ? <mark key={i}>{p}</mark> : p))}
    </>
  );
}
