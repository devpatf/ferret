import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import s from "./config.module.css";
import { usePageTitle } from "../../app/title";
import { isApiError } from "../../api/client";
import { q } from "../../api/queries";
import type { IdentityProvider } from "../../api/types";
import { useT } from "../../i18n";
import { Badge, Button, Card, CardBody, CardHeader, CommandChip, Empty, Icon, Input, JsonView, Kv, Notice, PageHeader, SectionHeader, SkeletonRows, TableWrap, Tag, GroupTag } from "../../ui";
import { useDebounced } from "../../lib/hooks";

export default function CfgIdp() {
  const t = useT();
  usePageTitle(t("nav.idp"));
  const idps = useQuery(q.idps());
  const system = useQuery(q.system());
  return (
    <>
      <PageHeader title={t("nav.idp")} description={t("idp.lead")} />
      <Notice icon="file">{t("idp.readOnly")}</Notice>
      <div style={{ height: 16 }} />
      {idps.isPending ? (
        <SkeletonRows rows={3} h={80} />
      ) : idps.isError ? (
        <Notice tone="err">{idps.error.message}</Notice>
      ) : idps.data.length === 0 ? (
        <Card>
          <Empty title={t("idp.empty")} icon="id" command="ferret config check">
            {t("idp.emptyBody")}
          </Empty>
        </Card>
      ) : (
        <div className="stack">
          {idps.data.map((p) => (
            <Provider key={p.id} p={p} callback={`${system.data?.public_url ?? location.origin}/auth/oidc/${p.id}/callback`} />
          ))}
        </div>
      )}
    </>
  );
}

interface Rule {
  value: string;
  group?: string;
  role?: string;
}

/** One row per IdP group named in group_map or role_map (the claim is always groups_claim). */
function rulesOf(p: IdentityProvider): Rule[] {
  const gm = p.group_map ?? {};
  const rm = p.role_map ?? {};
  return [...new Set([...Object.keys(gm), ...Object.keys(rm)])].sort().map((v) => ({ value: v, group: gm[v], role: rm[v] }));
}

function Provider({ p, callback }: { p: IdentityProvider; callback: string }) {
  const t = useT();
  const rules = rulesOf(p);
  const passThrough = Object.keys(p.group_map ?? {}).length === 0;
  return (
    <Card>
      <CardHeader title={<span className="row"><Icon name="id" className="subtle" />{p.name}<span className="subtle mono small">{p.id}</span></span>}>
        <Badge tone="ok" icon="sso">OIDC</Badge>
      </CardHeader>
      <CardBody className={s.idpCard}>
        <Kv
          four
          items={[
            [t("idp.issuer"), <code key="i">{p.issuer}</code>],
            [t("idp.clientId"), <code key="c">{p.client_id ?? "—"}</code>],
            [t("idp.scopes"), <span key="s" className="row">{(p.scopes ?? []).map((x) => <Tag key={x} k={x} />)}</span>],
            [t("idp.groupsClaim"), <code key="g">{p.groups_claim || "groups"}</code>],
            [t("idp.usernameClaim"), <code key="u">{p.username_claim || "preferred_username"}</code>],
            [t("idp.allowedGroups"), p.allowed_groups.length ? <span key="a" className="row">{p.allowed_groups.map((x) => <Tag key={x} k={x} />)}</span> : t("idp.anyGroup")],
            [t("idp.autoCreate"), p.auto_create ? t("common.yes") : t("common.no")],
          ]}
        />
        <div className="stack">
          <div className="label">{t("idp.redirect")}</div>
          <CommandChip command={callback} prompt="" />
        </div>
        <SectionHeader title={t("idp.mapping")} sub={t("idp.mappingSub")} first />
        {passThrough && <span className="muted small">{t("idp.passThrough")}</span>}
        {rules.length === 0 ? null : (
          <TableWrap label={t("idp.mapping")}>
            <table>
              <thead>
                <tr>
                  <th>{t("idp.claim")}</th>
                  <th>{t("idp.value")}</th>
                  <th>{t("idp.toGroup")}</th>
                  <th>{t("idp.toRole")}</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((m) => (
                  <tr key={m.value}>
                    <td><code>{p.groups_claim || "groups"}</code></td>
                    <td><code>{m.value}</code></td>
                    <td>{m.group ? <Tag k={m.group} /> : <span className="subtle">—</span>}</td>
                    <td>{m.role ? <Badge tone={m.role === "admin" ? "accent" : m.role === "auditor" ? "seal" : "default"}>{t(`role.${m.role}`)}</Badge> : <span className="subtle">—</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
        <Preview p={p} rules={rules} />
      </CardBody>
    </Card>
  );
}

function Preview({ p, rules }: { p: IdentityProvider; rules: Rule[] }) {
  const t = useT();
  const [user, setUser] = useState("");
  const du = useDebounced(user.trim(), 400);
  const pv = useQuery(q.idpPreview(p.id, du));
  const m = pv.data?.mapping;
  return (
    <div className="stack">
      <SectionHeader title={t("idp.preview")} sub={t("idp.previewSub")} first />
      <div className="row">
        <Input style={{ width: 260 }} value={user} onChange={(e) => setUser(e.target.value)} placeholder={t("idp.previewPh")} aria-label={t("idp.previewPh")} mono />
        {pv.isFetching && <span className="subtle small">{t("common.loading")}</span>}
        {user && <Button size="sm" variant="ghost" onClick={() => setUser("")}>{t("common.clear")}</Button>}
      </div>
      {pv.isError && <Notice tone={isApiError(pv.error, "not_found") ? undefined : "err"} icon="user">{isApiError(pv.error, "not_found") ? t("idp.noLogin", { user: du }) : pv.error.message}</Notice>}
      {pv.data && m && (
        <div className={s.previewGrid}>
          <div className="stack">
            <div className="label">{t("idp.claims")}</div>
            <JsonView value={pv.data.claims} />
          </div>
          <div className="stack">
            <div className="label">{t("idp.rules")}</div>
            <ul style={{ listStyle: "none", margin: 0, padding: 0, display: "grid", gap: 6 }}>
              {rules.length === 0 && <li className="muted small">{t("idp.passThrough")}</li>}
              {rules.map((r) => ({ ...r, matched: m.idp_groups.includes(r.value) })).map((r) => (
                <li key={r.value} className="row small">
                  <Icon name={r.matched ? "check" : "dash"} className={r.matched ? s.matched : s.unmatched} />
                  <code>{`${p.groups_claim || "groups"} ∋ ${r.value}`}</code>
                  <span className="subtle">→</span>
                  {r.group && <Tag k={r.group} />}
                  {r.role && <Badge>{t(`role.${r.role}`)}</Badge>}
                </li>
              ))}
            </ul>
            <div className="label">{t("idp.result")}</div>
            <Kv
              items={[
                [t("users.login"), <code key="u">{m.username || "—"}</code>],
                [t("users.groups"), <span key="g" className="row">{m.groups.map((g) => <GroupTag key={g} name={g} providers={[p.id]} />)}{!m.groups.length && "—"}</span>],
                [t("users.email"), m.email ? <span key="e">{m.email} {m.email_verified ? <Badge tone="ok">{t("idp.verified")}</Badge> : <Badge tone="warn">{t("idp.unverified")}</Badge>}</span> : "—"],
                [t("users.roles"), <span key="r" className="row">{m.roles.map((r) => <Badge key={r}>{t(`role.${r}`)}</Badge>)}{!m.roles.length && "—"}</span>],
                [t("idp.signIn"), m.allowed ? <Badge key="a" tone="ok">{t("idp.allowed")}</Badge> : <Badge key="a" tone="err">{m.denied_reason || t("idp.denied")}</Badge>],
              ]}
            />
          </div>
        </div>
      )}
    </div>
  );
}
