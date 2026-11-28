import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./requests.module.css";
import { usePageTitle } from "../../app/title";
import { useSession } from "../../app/session";
import { api, isApiError } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { AccessRequest, Grant } from "../../api/types";
import { useT, type TFunc } from "../../i18n";
import { Badge, Button, ButtonLink, Card, Dialog, Empty, Field, Notice, PageHeader, SectionHeader, SkeletonRows, TableWrap, Textarea, Who, cx, toast, tableCls } from "../../ui";
import { hms, humanDuration, parseGoDuration, relative, when } from "../../lib/fmt";
import { useNow } from "../../lib/hooks";

export function statusTone(st: string) {
  return st === "approved" ? "ok" : st === "pending" ? "warn" : st === "denied" ? "err" : "default";
}

export default function Requests() {
  const t = useT();
  usePageTitle(t("nav.requests"));
  const { approver, admin } = useSession();
  return (
    <>
      <PageHeader title={t("nav.requests")} description={t("requests.lead")} />
      {approver && <Inbox />}
      <Mine first={!approver} />
      {approver && <Decided />}
      {(approver || admin) && <Grants admin={admin} />}
    </>
  );
}

function Inbox() {
  const t = useT();
  const { me } = useSession();
  const inbox = useQuery(q.inbox("pending"));
  const [done, setDone] = useState<Record<string, "approved" | "denied">>({});
  const [deny, setDeny] = useState<AccessRequest | null>(null);
  const items = inbox.data ?? [];
  return (
    <>
      <SectionHeader first title={t("requests.waiting")} sub={me.groups.length ? t("requests.youApprove") : undefined} />
      {inbox.isPending ? (
        <SkeletonRows rows={2} h={120} />
      ) : inbox.isError ? (
        <Notice tone="err">{inbox.error.message}</Notice>
      ) : items.length === 0 ? (
        <Card>
          <Empty title={t("requests.inboxEmpty")} icon="inbox">
            {t("requests.inboxEmptyBody")}
          </Empty>
        </Card>
      ) : (
        <div className={s.inbox}>
          {items.map((r) => (done[r.id] ? <DoneCard key={r.id} r={r} d={done[r.id]!} t={t} /> : <InboxCard key={r.id} r={r} self={r.user_id === me.user.id} onDone={(d) => setDone((x) => ({ ...x, [r.id]: d }))} onDeny={() => setDeny(r)} />))}
        </div>
      )}
      {deny && (
        <DenyDialog
          r={deny}
          onClose={() => setDeny(null)}
          onDone={() => {
            setDone((x) => ({ ...x, [deny.id]: "denied" }));
            setDeny(null);
          }}
        />
      )}
    </>
  );
}

function InboxCard({ r, self, onDone, onDeny }: { r: AccessRequest; self: boolean; onDone: (d: "approved") => void; onDeny: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const now = useNow();
  const dur = humanDuration(parseGoDuration(r.duration));
  const approve = useMutation({
    mutationFn: () => api.post(`${V1}/requests/${r.id}/decide`, { decision: "approved", comment: "" }),
    onSuccess: () => {
      onDone("approved");
      void qc.invalidateQueries({ queryKey: ["requests"] });
      void qc.invalidateQueries({ queryKey: ["grants"] });
      toast(t("requests.approvedToast", { user: r.user_name }), { icon: "check" });
    },
    onError: (e) => toast(isApiError(e) ? e.message : t("common.error"), { icon: "x", tone: "err" }),
  });
  const got = (r.approvals ?? []).filter((a) => a.decision === "approved").length;
  return (
    <Card className={s.req}>
      <div>
        <h3>
          <Who name={r.user_name} size="md" />
          {t("requests.wants")} <code>{`${r.login}@${r.target_name}`}</code>
          <Badge tone="warn" icon="clock">
            {t("requests.waitingFor", { d: humanDuration(Math.max(60, Math.round((now - new Date(r.created_at).getTime()) / 60000) * 60)) })}
          </Badge>
        </h3>
        <blockquote>{r.reason}</blockquote>
        <div className={s.meta}>
          <span>
            {t("requests.duration")} <b className="num">{dur}</b>
          </span>
          <span>
            {t("requests.policy")} <code>{r.policy}</code> · {t("requests.approvalsOf", { got, need: r.required || 1 })}
          </span>
          <span>{t("requests.created", { time: when(r.created_at) })}</span>
        </div>
        {(r.approvals ?? []).length > 0 && (
          <div className={s.approvals}>
            {(r.approvals ?? []).map((a, i) => (
              <Badge key={i} tone={a.decision === "approved" ? "ok" : "err"} icon={a.decision === "approved" ? "check" : "x"}>
                {a.user_name}
              </Badge>
            ))}
          </div>
        )}
      </div>
      <div className={s.acts}>
        {self ? (
          <span className="small subtle">{t("requests.noSelf")}</span>
        ) : (
          <>
            <Button variant="primary" icon="check" busy={approve.isPending} onClick={() => approve.mutate()}>
              {t("requests.approveFor", { d: dur })}
            </Button>
            <Button variant="danger" onClick={onDeny} disabled={approve.isPending}>
              {t("requests.deny")}
            </Button>
          </>
        )}
      </div>
    </Card>
  );
}

function DoneCard({ r, d, t }: { r: AccessRequest; d: "approved" | "denied"; t: TFunc }) {
  const now = useNow();
  const [decidedAt] = useState(now);
  const until = new Date(decidedAt + parseGoDuration(r.duration) * 1000);
  return (
    <Card className={cx(s.req, s.done)}>
      <div>
        <h3>
          <Badge tone={d === "approved" ? "ok" : "err"} icon={d === "approved" ? "check" : "x"}>
            {t(`requests.status.${d}`)}
          </Badge>
          {r.user_name} → <code>{`${r.login}@${r.target_name}`}</code>
        </h3>
        <div className={s.meta}>
          {d === "approved" && (r.required ?? 1) <= 1 && <span>{t("requests.grantUntil", { time: hms(until).slice(0, 5) })}</span>}
          {d === "approved" && (r.required ?? 1) > 1 && <span>{t("requests.moreNeeded")}</span>}
          <span>{t("requests.notified", { user: r.user_name })}</span>
        </div>
      </div>
    </Card>
  );
}

function DenyDialog({ r, onClose, onDone }: { r: AccessRequest; onClose: () => void; onDone: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const [comment, setComment] = useState("");
  const m = useMutation({
    mutationFn: () => api.post(`${V1}/requests/${r.id}/decide`, { decision: "denied", comment }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["requests"] });
      toast(t("requests.deniedToast", { user: r.user_name }), { icon: "x" });
      onDone();
    },
  });
  return (
    <Dialog
      title={t("requests.denyTitle", { what: `${r.login}@${r.target_name}` })}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="danger-solid" busy={m.isPending} onClick={() => m.mutate()}>
            {t("requests.deny")}
          </Button>
        </>
      }
    >
      {m.isError && <Notice tone="err">{isApiError(m.error) ? m.error.message : t("common.error")}</Notice>}
      <Field label={t("requests.comment")} hint={t("requests.commentHint", { user: r.user_name })} htmlFor="deny-c">
        <Textarea id="deny-c" value={comment} onChange={(e) => setComment(e.target.value)} data-autofocus placeholder={t("requests.commentPh")} />
      </Field>
    </Dialog>
  );
}

function Mine({ first }: { first: boolean }) {
  const t = useT();
  const qc = useQueryClient();
  const mine = useQuery(q.myRequests());
  const cancel = useMutation({
    mutationFn: (id: string) => api.post(`${V1}/my/requests/${id}/cancel`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["my-requests"] });
      toast(t("requests.canceled"));
    },
  });
  return (
    <>
      <SectionHeader first={first} title={t("requests.mine")} />
      {mine.isPending ? (
        <SkeletonRows rows={2} h={40} />
      ) : (mine.data ?? []).length === 0 ? (
        <Card>
          <Empty title={t("requests.mineEmpty")} icon="inbox" action={<ButtonLink to="/targets">{t("nav.targets")}</ButtonLink>} command="ferret request ledger --login readonly --for 2h --reason &quot;…&quot;">
            {t("requests.mineEmptyBody")}
          </Empty>
        </Card>
      ) : (
        <TableWrap label={t("requests.mine")}>
          <table>
            <thead>
              <tr>
                <th>{t("requests.access")}</th>
                <th>{t("requests.reason")}</th>
                <th>{t("requests.duration")}</th>
                <th>{t("common.status")}</th>
                <th>{t("requests.requested")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(mine.data ?? []).map((r) => (
                <tr key={r.id}>
                  <td>
                    <code>{`${r.login}@${r.target_name}`}</code>
                  </td>
                  <td className={cx("muted", tableCls.wrap)}>{r.reason}</td>
                  <td className="num">{humanDuration(parseGoDuration(r.duration))}</td>
                  <td>
                    <Badge tone={statusTone(r.status)}>{t(`requests.status.${r.status}`)}</Badge>
                  </td>
                  <td className="num">{when(r.created_at)}</td>
                  <td className={tableCls.right}>
                    {r.status === "pending" && (
                      <Button size="sm" variant="ghost" onClick={() => cancel.mutate(r.id)} busy={cancel.isPending && cancel.variables === r.id}>
                        {t("common.cancel")}
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      )}
    </>
  );
}

function Decided() {
  const t = useT();
  const all = useQuery(q.inbox(""));
  const rows = (all.data ?? []).filter((r) => r.status !== "pending").slice(0, 20);
  if (all.isPending || rows.length === 0) return null;
  return (
    <>
      <SectionHeader title={t("requests.recent")} />
      <TableWrap label={t("requests.recent")}>
        <table>
          <thead>
            <tr>
              <th>{t("requests.requester")}</th>
              <th>{t("requests.access")}</th>
              <th>{t("requests.reason")}</th>
              <th>{t("requests.decision")}</th>
              <th>{t("requests.by")}</th>
              <th>{t("requests.when")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const a = (r.approvals ?? [])[(r.approvals ?? []).length - 1];
              return (
                <tr key={r.id}>
                  <td>
                    <Who name={r.user_name} size="md" />
                  </td>
                  <td>
                    <code>{`${r.login}@${r.target_name}`}</code>
                  </td>
                  <td className={cx("muted", tableCls.wrap)}>{r.reason}</td>
                  <td>
                    <Badge tone={statusTone(r.status)}>{t(`requests.status.${r.status}`)}</Badge>
                  </td>
                  <td>{a ? a.user_name : <span className="subtle">{r.status === "expired" ? t("requests.noOne") : "—"}</span>}</td>
                  <td className={cx("muted", tableCls.wrap)}>{a?.comment || when(r.decided_at ?? r.created_at)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </TableWrap>
    </>
  );
}

function Grants({ admin }: { admin: boolean }) {
  const t = useT();
  const qc = useQueryClient();
  const grants = useQuery(q.grants());
  const { me } = useSession();
  // grants carry ids only: resolve names from the lists the caller may read
  const users = useQuery({ ...q.users(), enabled: admin });
  const targets = useQuery({ ...q.targets(), enabled: admin });
  const mine = useQuery({ ...q.myTargets(), enabled: !admin });
  const userName = (id: string) => (id === me.user.id ? me.user.name : users.data?.find((u) => u.id === id)?.name ?? id);
  const targetName = (id: string) => targets.data?.find((x) => x.id === id)?.name ?? mine.data?.find((x) => x.target.id === id)?.target.name ?? id;
  const now = useNow();
  const revoke = useMutation({
    mutationFn: (g: Grant) => api.post(`${V1}/grants/${g.id}/revoke`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["grants"] });
      toast(t("requests.revoked"), { icon: "stop" });
    },
  });
  const active = (grants.data ?? []).filter((g) => !g.revoked_at && new Date(g.valid_until).getTime() > now);
  if (grants.isPending || active.length === 0) return null;
  return (
    <>
      <SectionHeader title={t("requests.grants")} sub={t("requests.grantsSub")} />
      <TableWrap label={t("requests.grants")}>
        <table>
          <thead>
            <tr>
              <th>{t("requests.requester")}</th>
              <th>{t("requests.access")}</th>
              <th>{t("requests.until")}</th>
              <th>{t("requests.source")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {active.map((g) => (
              <tr key={g.id}>
                <td>
                  <Who name={userName(g.user_id)} size="md" />
                </td>
                <td>
                  <code>{`${g.login}@${targetName(g.target_id)}`}</code>
                </td>
                <td className="num">
                  {hms(g.valid_until).slice(0, 5)} UTC <span className="subtle">· {relative(g.valid_until, now)}</span>
                </td>
                <td>{g.source}</td>
                <td className={tableCls.right}>
                  {admin && (
                    <Button size="sm" variant="danger" onClick={() => revoke.mutate(g)} busy={revoke.isPending && revoke.variables?.id === g.id}>
                      {t("requests.revoke")}
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableWrap>
    </>
  );
}
