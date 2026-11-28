import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./config.module.css";
import { usePageTitle } from "../../app/title";
import { api, isApiError } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { Ticket } from "../../api/types";
import { useT } from "../../i18n";
import { Badge, Button, Card, Checkbox, CommandChip, Dialog, Empty, Field, LabeledInput, Notice, PageHeader, Select, SkeletonRows, TableWrap, toast, tableCls } from "../../ui";
import { relative, when } from "../../lib/fmt";
import { useNow } from "../../lib/hooks";

export default function CfgTickets() {
  const t = useT();
  usePageTitle(t("nav.tickets"));
  const tickets = useQuery(q.tickets());
  const targets = useQuery(q.targets());
  const users = useQuery(q.users());
  const qc = useQueryClient();
  const now = useNow();
  const [creating, setCreating] = useState(false);
  const [revoke, setRevoke] = useState<Ticket | null>(null);
  const del = useMutation({
    mutationFn: (tk: Ticket) => api.del(`${V1}/tickets/${tk.id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["tickets"] });
      toast(t("tickets.revoked"));
      setRevoke(null);
    },
  });
  const nameOf = (tk: Ticket) => targets.data?.find((x) => x.id === tk.target_id)?.name ?? tk.target_id;
  return (
    <>
      <PageHeader title={t("nav.tickets")} description={t("tickets.lead")} actions={<Button variant="primary" icon="plus" onClick={() => setCreating(true)}>{t("tickets.new")}</Button>} />
      {tickets.isPending ? (
        <SkeletonRows rows={3} h={44} />
      ) : tickets.isError ? (
        <Notice tone="err">{tickets.error.message}</Notice>
      ) : tickets.data.length === 0 ? (
        <Card>
          <Empty title={t("tickets.empty")} icon="ticket" action={<Button variant="primary" icon="plus" onClick={() => setCreating(true)}>{t("tickets.new")}</Button>}>
            {t("tickets.emptyBody")}
          </Empty>
        </Card>
      ) : (
        <TableWrap label={t("nav.tickets")}>
          <table>
            <thead>
              <tr>
                <th>{t("tickets.label")}</th>
                <th>{t("tickets.access")}</th>
                <th>{t("tickets.validUntil")}</th>
                <th>{t("tickets.usesLeft")}</th>
                <th>{t("tickets.createdBy")}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {tickets.data.map((tk) => {
                const expired = new Date(tk.valid_until).getTime() < now || tk.uses_left <= 0;
                return (
                  <tr key={tk.id}>
                    <td className={tableCls.wrap}>{tk.label}</td>
                    <td><code>{`${tk.login}@${nameOf(tk)}`}</code></td>
                    <td className="num">
                      {when(tk.valid_until)} UTC <span className="subtle">· {relative(tk.valid_until, now)}</span>
                    </td>
                    <td className="num">{expired ? <Badge>{t("tickets.used")}</Badge> : tk.uses_left}</td>
                    <td className="muted">{users.data?.find((u) => u.id === tk.created_by)?.name ?? tk.created_by} · {when(tk.created_at)}</td>
                    <td className={tableCls.right}>
                      <Button size="sm" variant="danger" onClick={() => setRevoke(tk)}>
                        {t("tickets.revoke")}
                      </Button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </TableWrap>
      )}
      {creating && <CreateTicket onClose={() => setCreating(false)} />}
      {revoke && (
        <Dialog
          title={t("tickets.revokeTitle", { label: revoke.label })}
          onClose={() => setRevoke(null)}
          footer={
            <>
              <Button onClick={() => setRevoke(null)}>{t("common.cancel")}</Button>
              <Button variant="danger-solid" busy={del.isPending} onClick={() => del.mutate(revoke)}>{t("tickets.revoke")}</Button>
            </>
          }
        >
          <p>{t("tickets.revokeBody")}</p>
        </Dialog>
      )}
    </>
  );
}

const VALID = ["1h", "8h", "24h", "72h", "168h"];

function CreateTicket({ onClose }: { onClose: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const targets = useQuery(q.targets());
  const system = useQuery(q.system());
  const [target, setTarget] = useState("");
  const [login, setLogin] = useState("");
  const [label, setLabel] = useState("");
  const [validFor, setValidFor] = useState("24h");
  const [uses, setUses] = useState(1);
  const [created, setCreated] = useState<{ ticket: Ticket; secret: string } | null>(null);
  const [ack, setAck] = useState(false);
  const m = useMutation({
    mutationFn: () => api.post<{ ticket: Ticket; secret: string }>(`${V1}/tickets`, { target, login, label, valid_for: validFor, uses }),
    onSuccess: (r) => {
      setCreated(r);
      void qc.invalidateQueries({ queryKey: ["tickets"] });
    },
  });
  const tname = targets.data?.find((x) => x.id === target)?.name ?? target;
  if (created)
    return (
      <Dialog title={t("tickets.createdTitle")} onClose={() => ack && onClose()} closable={ack} footer={<Button variant="primary" disabled={!ack} onClick={onClose}>{t("common.done")}</Button>}>
        <Notice tone="warn" icon="key" title={t("tickets.once")}>{t("tickets.onceBody", { label: created.ticket.label })}</Notice>
        <CommandChip command={created.secret} prompt="" />
        <Field label={t("tickets.howTo")}>
          <CommandChip command={`ssh -l ${created.ticket.login}@${tname} ${system.data?.ssh_host ?? "ferret.example.com"}`} />
        </Field>
        <p className="small muted">{t("tickets.howToBody")}</p>
        <Checkbox checked={ack} onChange={setAck}>{t("tickets.ack")}</Checkbox>
      </Dialog>
    );
  return (
    <Dialog
      title={t("tickets.new")}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="primary" busy={m.isPending} disabled={!target || !login || !label} onClick={() => m.mutate()}>{t("common.create")}</Button>
        </>
      }
    >
      <p>{t("tickets.newBody")}</p>
      {m.isError && <Notice tone="err">{isApiError(m.error) ? m.error.message : t("common.error")}</Notice>}
      <LabeledInput label={t("tickets.label")} value={label} onChange={(e) => setLabel(e.target.value)} placeholder={t("tickets.labelPh")} data-autofocus />
      <div className={s.grid2}>
        <Field label={t("session.target")} htmlFor="tk-t">
          <Select id="tk-t" mono value={target} onChange={(e) => setTarget(e.target.value)}>
            <option value="">—</option>
            {(targets.data ?? []).map((x) => (
              <option key={x.id} value={x.id}>{x.name}</option>
            ))}
          </Select>
        </Field>
        <LabeledInput label={t("targets.login")} mono value={login} onChange={(e) => setLogin(e.target.value.trim())} placeholder="deploy" />
      </div>
      <div className={s.grid2}>
        <Field label={t("tickets.validFor")} htmlFor="tk-v">
          <Select id="tk-v" value={validFor} onChange={(e) => setValidFor(e.target.value)}>
            {VALID.map((v) => <option key={v} value={v}>{v === "168h" ? "7d" : v}</option>)}
          </Select>
        </Field>
        <LabeledInput label={t("tickets.uses")} type="number" min={1} max={100} value={uses} onChange={(e) => setUses(Math.max(1, Number(e.target.value)))} />
      </div>
    </Dialog>
  );
}
