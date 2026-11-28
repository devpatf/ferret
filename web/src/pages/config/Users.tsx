import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./config.module.css";
import { usePageTitle } from "../../app/title";
import { useSession } from "../../app/session";
import { api, isApiError } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { User } from "../../api/types";
import { useT } from "../../i18n";
import { Avatar, Badge, Button, Card, Checkbox, Dialog, Drawer, Empty, Input, Kv, LabeledInput, Notice, PageHeader, SkeletonRows, TableWrap, Tag, tableCls, toast } from "../../ui";
import { relative, when } from "../../lib/fmt";

const ROLES = ["admin", "auditor", "user"] as const;

export default function CfgUsers() {
  const t = useT();
  usePageTitle(t("nav.users"));
  const users = useQuery(q.users());
  const system = useQuery(q.system());
  const [params, setParams] = useSearchParams();
  const [filter, setFilter] = useState("");
  const [creating, setCreating] = useState(false);
  const openId = params.get("user");
  const open = users.data?.find((u) => u.id === openId) ?? null;
  const list = useMemo(() => {
    const f = filter.toLowerCase();
    return (users.data ?? []).filter((u) => !f || `${u.name} ${u.email ?? ""} ${u.display_name ?? ""} ${(u.groups ?? []).join(" ")}`.toLowerCase().includes(f));
  }, [users.data, filter]);
  const providerName = (src: string) => (src.startsWith("oidc:") ? system.data?.providers.find((p) => p.id === src.slice(5))?.name ?? src.slice(5) : t("users.local"));
  return (
    <>
      <PageHeader
        title={t("nav.users")}
        description={t("users.lead")}
        actions={
          <Button icon="plus" onClick={() => setCreating(true)}>
            {t("users.newLocal")}
          </Button>
        }
      />
      <div className={s.toolbar}>
        <Input type="search" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={t("users.filter")} aria-label={t("users.filter")} />
      </div>
      {users.isPending ? (
        <SkeletonRows rows={6} h={44} />
      ) : users.isError ? (
        <Notice tone="err">{users.error.message}</Notice>
      ) : list.length === 0 ? (
        <Card>
          <Empty title={t("users.empty")} icon="user">{t("users.emptyBody")}</Empty>
        </Card>
      ) : (
        <TableWrap label={t("nav.users")}>
          <table>
            <thead>
              <tr>
                <th>{t("users.user")}</th>
                <th>{t("users.source")}</th>
                <th>{t("users.roles")}</th>
                <th>{t("users.groups")}</th>
                <th>{t("users.lastSso")}</th>
                <th>{t("common.status")}</th>
              </tr>
            </thead>
            <tbody>
              {list.map((u) => (
                <tr key={u.id} className={tableCls.click} tabIndex={0} onClick={() => setParams({ user: u.id })} onKeyDown={(e) => e.key === "Enter" && setParams({ user: u.id })}>
                  <td>
                    <span className={s.nameCell}>
                      <Avatar name={u.name} />
                      <span>
                        <b>{u.name}</b>
                        {(u.email || u.display_name) && <small>{u.display_name ?? u.email}</small>}
                      </span>
                    </span>
                  </td>
                  <td>{providerName(u.source)}</td>
                  <td>
                    <span className="row">
                      {(u.roles ?? []).map((r) => (
                        <Badge key={r} tone={r === "admin" ? "accent" : r === "auditor" ? "seal" : "default"}>{t(`role.${r}`)}</Badge>
                      ))}
                      {u.break_glass && <Badge tone="warn" icon="shield">{t("users.breakglass")}</Badge>}
                    </span>
                  </td>
                  <td className="muted">{(u.groups ?? []).join(", ") || "—"}</td>
                  <td className="num">{u.last_sso_at ? relative(u.last_sso_at) : "—"}</td>
                  <td>
                    <Badge tone={u.status === "active" ? "ok" : "default"}>{u.status === "active" ? t("common.active") : t("common.disabled")}</Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      )}
      {open && <UserDrawer u={open} provider={providerName(open.source)} onClose={() => setParams({})} />}
      {creating && <NewUserDialog onClose={() => setCreating(false)} />}
    </>
  );
}

function UserDrawer({ u, provider, onClose }: { u: User; provider: string; onClose: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const { me } = useSession();
  const [roles, setRoles] = useState<string[]>(u.roles ?? []);
  const [confirm, setConfirm] = useState<"disable" | "delete" | null>(null);
  useEffect(() => setRoles(u.roles ?? []), [u]);
  const self = u.id === me.user.id;
  const saveRoles = useMutation({
    mutationFn: () => api.put(`${V1}/users/${u.id}/roles`, { roles }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["users"] });
      toast(t("users.rolesSaved"));
    },
  });
  const disable = useMutation({
    mutationFn: () => api.post(`${V1}/users/${u.id}/disable`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["users"] });
      void qc.invalidateQueries({ queryKey: ["sessions"] });
      toast(t("users.disabledToast", { name: u.name }), { icon: "stop" });
      setConfirm(null);
    },
  });
  const enable = useMutation({
    mutationFn: () => api.post(`${V1}/users/${u.id}/enable`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["users"] });
      toast(t("users.enabledToast", { name: u.name }));
    },
    onError: (e) => toast(isApiError(e) ? e.message : t("common.error"), { icon: "x", tone: "err" }),
  });
  const remove = useMutation({
    mutationFn: () => api.del(`${V1}/users/${u.id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["users"] });
      toast(t("users.deleted"));
      onClose();
    },
  });
  const dirty = [...roles].sort().join() !== [...(u.roles ?? [])].sort().join();
  return (
    <Drawer
      title={u.display_name || u.name}
      label={u.name}
      icon={<Avatar name={u.name} />}
      onClose={onClose}
      footer={
        <>
          {u.status === "active" && !self && (
            <Button variant="danger" icon="stop" onClick={() => setConfirm("disable")}>
              {t("users.disable")}
            </Button>
          )}
          {u.status !== "active" && (
            <Button icon="check" busy={enable.isPending} onClick={() => enable.mutate()}>
              {t("users.enable")}
            </Button>
          )}
          {!self && u.source === "local" && (
            <Button variant="ghost" icon="trash" onClick={() => setConfirm("delete")}>
              {t("common.delete")}
            </Button>
          )}
        </>
      }
    >
      <Kv
        items={[
          [t("users.login"), <code key="n">{u.name}</code>],
          [t("users.email"), u.email || "—"],
          [t("users.source"), provider],
          [t("users.created"), `${when(u.created_at)} UTC`],
          [t("users.lastSso"), u.last_sso_at ? `${when(u.last_sso_at)} UTC · ${relative(u.last_sso_at)}` : "—"],
          [t("users.groups"), (u.groups ?? []).length ? <span key="g" className="row">{(u.groups ?? []).map((g) => <Tag key={g} k={g} />)}</span> : "—"],
          [t("common.status"), u.status],
        ]}
      />
      {u.break_glass && <Notice tone="warn" icon="shield">{t("users.breakglassNote")}</Notice>}
      <div className="stack">
        <div className="label">{t("users.roles")}</div>
        <div className={s.checks}>
          {ROLES.map((r) => (
            <Checkbox key={r} checked={roles.includes(r)} disabled={self && r === "admin"} onChange={(v) => setRoles((x) => (v ? [...x, r] : x.filter((y) => y !== r)))}>
              {t(`role.${r}`)} <span className="subtle small">· {t(`users.roleHint.${r}`)}</span>
            </Checkbox>
          ))}
        </div>
        {roles.includes("admin") && roles.includes("auditor") && <Notice tone="warn">{t("users.sodWarning")}</Notice>}
        {u.source.startsWith("oidc:") && <p className="small muted">{t("users.idpRolesNote")}</p>}
        {saveRoles.isError && <Notice tone="err">{isApiError(saveRoles.error) ? saveRoles.error.message : t("common.error")}</Notice>}
        <div>
          <Button variant="primary" disabled={!dirty} busy={saveRoles.isPending} onClick={() => saveRoles.mutate()}>
            {t("users.saveRoles")}
          </Button>
        </div>
      </div>
      {confirm && (
        <Dialog
          title={confirm === "disable" ? t("users.disableTitle", { name: u.name }) : t("users.deleteTitle", { name: u.name })}
          onClose={() => setConfirm(null)}
          footer={
            <>
              <Button onClick={() => setConfirm(null)}>{t("common.cancel")}</Button>
              <Button variant="danger-solid" busy={disable.isPending || remove.isPending} onClick={() => (confirm === "disable" ? disable.mutate() : remove.mutate())}>
                {confirm === "disable" ? t("users.disable") : t("common.delete")}
              </Button>
            </>
          }
        >
          <p>{confirm === "disable" ? t("users.disableBody") : t("users.deleteBody")}</p>
          {(disable.isError || remove.isError) && <Notice tone="err">{String((disable.error ?? remove.error)?.message)}</Notice>}
        </Dialog>
      )}
    </Drawer>
  );
}

function NewUserDialog({ onClose }: { onClose: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const m = useMutation({
    mutationFn: () => api.post(`${V1}/users`, { name, email: email || undefined, password }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["users"] });
      toast(t("users.createdToast", { name }));
      onClose();
    },
  });
  return (
    <Dialog
      title={t("users.newLocal")}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="primary" busy={m.isPending} disabled={!name || password.length < 12} onClick={() => m.mutate()}>
            {t("common.create")}
          </Button>
        </>
      }
    >
      <Notice tone="warn" icon="shield">{t("users.localNote")}</Notice>
      {m.isError && <Notice tone="err">{isApiError(m.error) ? m.error.message : t("common.error")}</Notice>}
      <LabeledInput label={t("users.login")} mono value={name} onChange={(e) => setName(e.target.value)} placeholder="breakglass2" data-autofocus />
      <LabeledInput label={t("users.email")} type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="ops@example.com" />
      <LabeledInput label={t("login.password")} type="password" value={password} onChange={(e) => setPassword(e.target.value)} hint={t("setup.pwHint")} autoComplete="new-password" />
    </Dialog>
  );
}
