import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import s from "./config.module.css";
import { usePageTitle } from "../../app/title";
import { isApiError } from "../../api/client";
import { q } from "../../api/queries";
import type { IdentityProvider } from "../../api/types";
import { useT } from "../../i18n";
import { Badge, Button, Card, CardBody, CardHeader, CommandChip, Empty, Icon, Input, JsonView, Kv, Notice, PageHeader, SectionHeader, SkeletonRows, TableWrap, Tag } from "../../ui";
import { relative, when } from "../../lib/fmt";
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

function Provider({ p, callback }: { p: IdentityProvider; callback: string }) {
  const t = useT();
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
            [t("idp.groupsClaim"), <code key="g">{p.groups_claim ?? "groups"}</code>],
            [t("idp.usernameClaim"), <code key="u">{p.username_claim ?? "preferred_username"}</code>],
            [t("idp.backchannel"), p.backchannel_logout ? t("common.yes") : t("common.no")],
          ]}
        />
        <div className="stack">
          <div className="label">{t("idp.redirect")}</div>
          <CommandChip command={callback} prompt="" />
        </div>
        <SectionHeader title={t("idp.mapping")} sub={t("idp.mappingSub")} first />
        {(p.mappings ?? []).length === 0 ? (
          <span className="muted small">{t("idp.noMapping")}</span>
        ) : (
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
                {(p.mappings ?? []).map((m, i) => (
                  <tr key={i}>
                    <td><code>{m.claim}</code></td>
                    <td><code>{m.value}</code></td>
                    <td>{m.group ? <Tag k={m.group} /> : <span className="subtle">—</span>}</td>
                    <td>{m.role ? <Badge tone={m.role === "admin" ? "accent" : m.role === "auditor" ? "seal" : "default"}>{t(`role.${m.role}`)}</Badge> : <span className="subtle">—</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
        <Preview id={p.id} />
      </CardBody>
    </Card>
  );
}

function Preview({ id }: { id: string }) {
  const t = useT();
  const [user, setUser] = useState("");
  const du = useDebounced(user.trim(), 400);
  const pv = useQuery(q.idpPreview(id, du));
  return (
    <div className="stack">
      <SectionHeader title={t("idp.preview")} sub={t("idp.previewSub")} first />
      <div className="row">
        <Input style={{ width: 260 }} value={user} onChange={(e) => setUser(e.target.value)} placeholder={t("idp.previewPh")} aria-label={t("idp.previewPh")} mono />
        {pv.isFetching && <span className="subtle small">{t("common.loading")}</span>}
        {user && <Button size="sm" variant="ghost" onClick={() => setUser("")}>{t("common.clear")}</Button>}
      </div>
      {pv.isError && <Notice tone={isApiError(pv.error, "not_found") ? undefined : "err"} icon="user">{isApiError(pv.error, "not_found") ? t("idp.noLogin", { user: du }) : pv.error.message}</Notice>}
      {pv.data && (
        <div className={s.previewGrid}>
          <div className="stack">
            <div className="label">{t("idp.claims", { time: pv.data.last_login ? `${when(pv.data.last_login)} UTC · ${relative(pv.data.last_login)}` : "—" })}</div>
            <JsonView value={pv.data.claims} />
          </div>
          <div className="stack">
            <div className="label">{t("idp.rules")}</div>
            <ul style={{ listStyle: "none", margin: 0, padding: 0, display: "grid", gap: 6 }}>
              {(pv.data.rules ?? []).map((r, i) => (
                <li key={i} className="row small">
                  <Icon name={r.matched ? "check" : "dash"} className={r.matched ? s.matched : s.unmatched} />
                  <code>{`${r.claim} ∋ ${r.value}`}</code>
                  <span className="subtle">→</span>
                  {r.group && <Tag k={r.group} />}
                  {r.role && <Badge>{t(`role.${r.role}`)}</Badge>}
                </li>
              ))}
            </ul>
            <div className="label">{t("idp.result")}</div>
            <Kv
              items={[
                [t("users.groups"), <span key="g" className="row">{pv.data.groups.map((g) => <Tag key={g} k={g} />)}</span>],
                [t("users.roles"), <span key="r" className="row">{pv.data.roles.map((r) => <Badge key={r}>{t(`role.${r}`)}</Badge>)}</span>],
              ]}
            />
          </div>
        </div>
      )}
    </div>
  );
}
