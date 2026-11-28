import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./config.module.css";
import { usePageTitle } from "../../app/title";
import { api, isApiError } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { Group } from "../../api/types";
import { useT } from "../../i18n";
import { Badge, Button, Card, Checkbox, Dialog, Drawer, Empty, Icon, Input, Kv, LabeledInput, Notice, PageHeader, SkeletonRows, TableWrap, Who, tableCls, toast } from "../../ui";

export default function CfgGroups() {
  const t = useT();
  usePageTitle(t("nav.groups"));
  const groups = useQuery(q.groups());
  const [open, setOpen] = useState<Group | null>(null);
  const [creating, setCreating] = useState(false);
  const memberCount = (g: Group) => g.members.length;
  return (
    <>
      <PageHeader title={t("nav.groups")} description={t("groups.lead")} actions={<Button icon="plus" onClick={() => setCreating(true)}>{t("groups.new")}</Button>} />
      {groups.isPending ? (
        <SkeletonRows rows={5} h={44} />
      ) : groups.isError ? (
        <Notice tone="err">{groups.error.message}</Notice>
      ) : groups.data.length === 0 ? (
        <Card>
          <Empty title={t("groups.empty")} icon="users">{t("groups.emptyBody")}</Empty>
        </Card>
      ) : (
        <TableWrap label={t("nav.groups")}>
          <table>
            <thead>
              <tr>
                <th>{t("common.name")}</th>
                <th>{t("groups.source")}</th>
                <th>{t("groups.members")}</th>
                <th>{t("users.roles")}</th>
              </tr>
            </thead>
            <tbody>
              {groups.data.map((g) => (
                <tr key={g.id} className={tableCls.click} tabIndex={0} onClick={() => setOpen(g)} onKeyDown={(e) => e.key === "Enter" && setOpen(g)}>
                  <td>
                    <span className={s.nameCell}>
                      <Icon name="users" className="subtle" />
                      <b>{g.name}</b>
                    </span>
                  </td>
                  <td>{g.source === "idp" ? <Badge icon="id">{t("groups.fromIdp", { ref: g.idp_ref ?? "" })}</Badge> : <Badge>{t("groups.local")}</Badge>}</td>
                  <td className="num">{memberCount(g)}</td>
                  <td>
                    <span className="row">
                      {(g.roles ?? []).map((r) => (
                        <Badge key={r} tone={r === "admin" ? "accent" : r === "auditor" ? "seal" : "default"}>{t(`role.${r}`)}</Badge>
                      ))}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      )}
      {open && <GroupDrawer g={open} onClose={() => setOpen(null)} />}
      {creating && <NewGroup onClose={() => setCreating(false)} />}
    </>
  );
}

function GroupDrawer({ g, onClose }: { g: Group; onClose: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const users = useQuery(q.users());
  const initial = useMemo(() => g.members ?? [], [g]);
  const [members, setMembers] = useState<string[]>(initial);
  const [roles, setRoles] = useState<string[]>(g.roles ?? []);
  const [filter, setFilter] = useState("");
  const [del, setDel] = useState(false);
  useEffect(() => setMembers(initial), [initial]);
  const idp = g.source === "idp";
  // groups from `ferret apply` can only be changed with a token sending managed_by=file (409 otherwise)
  const ro = g.managed_by === "file";
  const save = useMutation({
    mutationFn: async () => {
      if (!idp) await api.put(`${V1}/groups/${g.id}/members`, { user_ids: members });
      await api.put(`${V1}/groups/${g.id}/roles`, { roles });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["groups"] });
      void qc.invalidateQueries({ queryKey: ["users"] });
      toast(t("groups.saved"));
      onClose();
    },
  });
  const remove = useMutation({
    mutationFn: () => api.del(`${V1}/groups/${g.id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["groups"] });
      toast(t("groups.deleted"));
      onClose();
    },
  });
  const f = filter.toLowerCase();
  return (
    <Drawer
      title={g.name}
      icon={<Icon name="users" className="muted" />}
      onClose={onClose}
      footer={
        <>
          {!idp && !ro && (
            <Button variant="ghost" icon="trash" onClick={() => setDel(true)}>
              {t("common.delete")}
            </Button>
          )}
          <span className="grow" />
          {!ro && (
            <Button variant="primary" busy={save.isPending} onClick={() => save.mutate()}>
              {t("common.save")}
            </Button>
          )}
        </>
      }
    >
      <Kv items={[[t("groups.source"), idp ? t("groups.fromIdp", { ref: g.idp_ref ?? "" }) : t("groups.local")]]} />
      {idp && <Notice icon="id">{t("groups.idpNote")}</Notice>}
      {ro && <Notice icon="file">{t("groups.fileManaged")}</Notice>}
      {save.isError && <Notice tone="err">{isApiError(save.error) ? save.error.message : t("common.error")}</Notice>}
      <div className="stack">
        <div className="label">{t("users.roles")}</div>
        <div className={s.checks}>
          {["admin", "auditor"].map((r) => (
            <Checkbox key={r} checked={roles.includes(r)} disabled={ro} onChange={(v) => setRoles((x) => (v ? [...x, r] : x.filter((y) => y !== r)))}>
              {t(`role.${r}`)}
            </Checkbox>
          ))}
        </div>
        <p className="small muted">{t("groups.rolesHint")}</p>
      </div>
      <div className="stack">
        <div className="label">{t("groups.members")} · {members.length}</div>
        {!idp && <Input type="search" placeholder={t("users.filter")} value={filter} onChange={(e) => setFilter(e.target.value)} aria-label={t("users.filter")} />}
        <div className={s.memberList}>
          {(users.data ?? [])
            .filter((u) => !f || u.name.includes(f) || (u.email ?? "").includes(f))
            .filter((u) => !idp || members.includes(u.id))
            .map((u) => (
              <Checkbox key={u.id} checked={members.includes(u.id)} disabled={idp || ro} onChange={(v) => setMembers((x) => (v ? [...x, u.id] : x.filter((y) => y !== u.id)))}>
                <Who name={u.name}>
                  {u.name} {u.email && <span className="subtle small">{u.email}</span>}
                </Who>
              </Checkbox>
            ))}
        </div>
      </div>
      {del && (
        <Dialog
          title={t("groups.deleteTitle", { name: g.name })}
          onClose={() => setDel(false)}
          footer={
            <>
              <Button onClick={() => setDel(false)}>{t("common.cancel")}</Button>
              <Button variant="danger-solid" busy={remove.isPending} onClick={() => remove.mutate()}>
                {t("common.delete")}
              </Button>
            </>
          }
        >
          <p>{t("groups.deleteBody")}</p>
        </Dialog>
      )}
    </Drawer>
  );
}

function NewGroup({ onClose }: { onClose: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const m = useMutation({
    mutationFn: () => api.post(`${V1}/groups`, { name }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["groups"] });
      toast(t("groups.created"));
      onClose();
    },
  });
  return (
    <Dialog
      title={t("groups.new")}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="primary" disabled={!name} busy={m.isPending} onClick={() => m.mutate()}>
            {t("common.create")}
          </Button>
        </>
      }
    >
      <p>{t("groups.newBody")}</p>
      {m.isError && <Notice tone="err">{isApiError(m.error) ? m.error.message : t("common.error")}</Notice>}
      <LabeledInput label={t("common.name")} mono value={name} onChange={(e) => setName(e.target.value.trim())} placeholder="contractors" data-autofocus />
    </Dialog>
  );
}
