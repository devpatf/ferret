import { useState } from "react";
import { useSearchParams } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./profile.module.css";
import { QrCode } from "./QrCode";
import { usePageTitle } from "../../app/title";
import { useSession } from "../../app/session";
import { methodLabel } from "../../app/Shell";
import { api, isApiError, saveResponse } from "../../api/client";
import { keys, q, V1 } from "../../api/queries";
import type { ApiToken, SSHKey } from "../../api/types";
import { useT, type TFunc } from "../../i18n";
import { Avatar, Badge, Button, Card, CardBody, CardHeader, Checkbox, CommandChip, Dialog, Empty, Field, FingerprintChip, Icon, Kv, LabeledInput, Notice, PageHeader, Select, SkeletonRows, Tag, Textarea, toast } from "../../ui";
import { relative, when } from "../../lib/fmt";
import { createCredential, webauthnSupported } from "../../lib/webauthn";

export default function Profile() {
  const t = useT();
  usePageTitle(t("shell.profile"));
  const { me, role } = useSession();
  const [params] = useSearchParams();
  const system = useQuery(q.system());
  return (
    <>
      <PageHeader
        title={t("profile.title")}
        description={t("profile.lead")}
        actions={
          <Button icon="download" onClick={async () => saveResponse(await api.get<Response>(`${V1}/me/ssh-config`, undefined, { raw: true }), "ferret_ssh_config")}>
            {t("shell.sshConfig")}
          </Button>
        }
      />
      {params.get("setup") && me.mfa.passkeys === 0 && !me.mfa.totp && (
        <div style={{ marginBottom: 16 }}>
          <Notice tone="warn" icon="shield" title={t("profile.setupMfaTitle")}>
            {t("profile.setupMfaBody")}
          </Notice>
        </div>
      )}
      <div className={s.grid}>
        <Card>
          <CardHeader title={t("profile.account")}>
            <Avatar name={me.user.name} />
          </CardHeader>
          <CardBody>
            <Kv
              items={[
                [t("users.login"), <code key="n">{me.user.name}</code>],
                [t("users.email"), me.user.email || "—"],
                [t("users.roles"), <span key="r" className="row">{me.roles.map((r) => <Badge key={r} tone={r === "admin" ? "accent" : r === "auditor" ? "seal" : "default"}>{t(`role.${r}`)}</Badge>)}{!me.roles.length && t(`role.${role}`)}</span>],
                [t("users.groups"), <span key="g" className="row">{me.groups.map((g) => <Tag key={g} k={g} />)}{!me.groups.length && "—"}</span>],
                [t("profile.signedIn"), `${methodLabel(me.method, me.user.source, system.data?.providers)} · ${relative(me.auth_time)}`],
              ]}
            />
          </CardBody>
        </Card>
        <Card>
          <CardHeader title={t("profile.cli")} />
          <CardBody>
            <div className="stack">
              <p className="muted">{t("profile.cliBody")}</p>
              <CommandChip command="ferret login" />
              <CommandChip command={`ssh -J ${system.data?.ssh_host ?? "ferret.example.com"} root@db01`} />
            </div>
          </CardBody>
        </Card>
        <SshKeys t={t} />
        <Mfa t={t} />
        <Tokens t={t} />
      </div>
    </>
  );
}

function SshKeys({ t }: { t: TFunc }) {
  const qc = useQueryClient();
  const list = useQuery(q.keys());
  const [add, setAdd] = useState(false);
  const del = useMutation({
    mutationFn: (k: SSHKey) => api.del(`${V1}/me/keys/${k.id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["me", "keys"] });
      toast(t("profile.keyRemoved"));
    },
  });
  return (
    <Card className={s.full}>
      <CardHeader title={t("profile.keys")}>
        <Button size="sm" icon="plus" onClick={() => setAdd(true)}>{t("profile.addKey")}</Button>
      </CardHeader>
      {list.isPending ? (
        <CardBody><SkeletonRows rows={2} h={40} /></CardBody>
      ) : (list.data ?? []).length === 0 ? (
        <Empty title={t("profile.noKeys")} icon="key" command="cat ~/.ssh/id_ed25519.pub">{t("profile.noKeysBody")}</Empty>
      ) : (
        <div className={s.list}>
          {(list.data ?? []).map((k) => (
            <div key={k.id} className={s.item}>
              <Icon name="key" className="subtle" />
              <div style={{ minWidth: 0 }}>
                <div className="row">
                  <b>{k.comment || k.public_key.split(" ")[2] || k.public_key.split(" ")[0]}</b>
                  <FingerprintChip fp={k.fingerprint} alg={k.public_key.split(" ")[0]} />
                </div>
                <div className={s.meta}>
                  <span>{t("common.created")} {when(k.created_at)}</span>
                  <span>{t("common.lastUsed")} {k.last_used_at ? relative(k.last_used_at) : t("common.never")}</span>
                  {k.expires_at && <span>{t("common.expires")} {when(k.expires_at)}</span>}
                  {k.sso_freshness_days ? <span>{t("profile.freshness", { n: k.sso_freshness_days })}</span> : null}
                </div>
              </div>
              <Button size="sm" variant="ghost" icon="trash" aria-label={t("common.remove")} onClick={() => del.mutate(k)} busy={del.isPending && del.variables?.id === k.id} />
            </div>
          ))}
        </div>
      )}
      {add && <AddKey t={t} onClose={() => setAdd(false)} />}
    </Card>
  );
}

function AddKey({ t, onClose }: { t: TFunc; onClose: () => void }) {
  const qc = useQueryClient();
  const [pub, setPub] = useState("");
  const [comment, setComment] = useState("");
  const [expires, setExpires] = useState("");
  const [fresh, setFresh] = useState("14");
  const valid = /^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp\d+|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) [A-Za-z0-9+/=]+/.test(pub.trim());
  const m = useMutation({
    mutationFn: () => api.post(`${V1}/me/keys`, { public_key: pub.trim(), comment: comment || pub.trim().split(" ")[2] || "", expires_at: expires ? new Date(expires + "T23:59:59Z").toISOString() : undefined, sso_freshness_days: Number(fresh) || undefined }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["me", "keys"] });
      toast(t("profile.keyAdded"), { icon: "key" });
      onClose();
    },
  });
  return (
    <Dialog
      wide
      title={t("profile.addKey")}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="primary" disabled={!valid} busy={m.isPending} onClick={() => m.mutate()}>{t("common.add")}</Button>
        </>
      }
    >
      {m.isError && <Notice tone="err">{isApiError(m.error) ? m.error.message : t("common.error")}</Notice>}
      <Field label={t("profile.publicKey")} hint={t("profile.publicKeyHint")} error={pub && !valid ? t("profile.invalidKey") : undefined} htmlFor="pk">
        <Textarea id="pk" mono value={pub} onChange={(e) => setPub(e.target.value)} placeholder="ssh-ed25519 AAAAC3Nza… alice@laptop" data-autofocus spellCheck={false} />
      </Field>
      <div className="row" style={{ alignItems: "flex-start" }}>
        <LabeledInput label={t("profile.comment")} value={comment} onChange={(e) => setComment(e.target.value)} placeholder="alice@laptop" />
        <LabeledInput label={t("common.expires")} type="date" value={expires} onChange={(e) => setExpires(e.target.value)} hint={t("common.optional")} />
        <Field label={t("profile.freshnessLabel")} htmlFor="fr" hint={t("profile.freshnessHint")}>
          <Select id="fr" value={fresh} onChange={(e) => setFresh(e.target.value)}>
            <option value="0">{t("profile.noFreshness")}</option>
            {["1", "7", "14", "30"].map((d) => <option key={d} value={d}>{t("profile.days", { n: Number(d) })}</option>)}
          </Select>
        </Field>
      </div>
    </Dialog>
  );
}

function Mfa({ t }: { t: TFunc }) {
  const qc = useQueryClient();
  const list = useQuery(q.mfa());
  const [totp, setTotp] = useState(false);
  const [pk, setPk] = useState(false);
  const del = useMutation({
    mutationFn: (id: string) => api.del(`${V1}/me/mfa/${id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["me"] });
      toast(t("profile.mfaRemoved"));
    },
  });
  const items = list.data ?? [];
  return (
    <Card className={s.full}>
      <CardHeader title={t("profile.mfa")}>
        <span className="row">
          {webauthnSupported() && <Button size="sm" icon="passkey" onClick={() => setPk(true)}>{t("profile.addPasskey")}</Button>}
          <Button size="sm" icon="qr" onClick={() => setTotp(true)}>{t("profile.addTotp")}</Button>
        </span>
      </CardHeader>
      {list.isPending ? (
        <CardBody><SkeletonRows rows={2} h={40} /></CardBody>
      ) : items.length === 0 ? (
        <Empty title={t("profile.noMfa")} icon="passkey">{t("profile.noMfaBody")}</Empty>
      ) : (
        <div className={s.list}>
          {items.map((d) => (
            <div key={d.id} className={s.item}>
              <Icon name={d.kind === "totp" ? "qr" : "passkey"} className="subtle" />
              <div>
                <b>{d.name}</b> <Badge>{d.kind === "totp" ? "TOTP" : "Passkey"}</Badge>
                <div className={s.meta}>
                  <span>{t("common.created")} {when(d.created_at)}</span>
                  <span>{t("common.lastUsed")} {d.last_used_at ? relative(d.last_used_at) : t("common.never")}</span>
                </div>
              </div>
              <Button size="sm" variant="ghost" icon="trash" aria-label={t("common.remove")} busy={del.isPending && del.variables === d.id} onClick={() => del.mutate(d.id)} />
            </div>
          ))}
        </div>
      )}
      {del.isError && <CardBody><Notice tone="err">{isApiError(del.error) ? del.error.message : t("common.error")}</Notice></CardBody>}
      {totp && <TotpDialog t={t} onClose={() => setTotp(false)} />}
      {pk && <PasskeyDialog t={t} onClose={() => setPk(false)} />}
    </Card>
  );
}

function TotpDialog({ t, onClose }: { t: TFunc; onClose: () => void }) {
  const qc = useQueryClient();
  const begin = useQuery({ queryKey: ["totp-begin"], queryFn: () => api.post<{ secret: string; otpauth_url: string; enroll_id: string }>(`${V1}/me/mfa/totp/begin`), staleTime: Infinity, gcTime: 0, retry: false });
  const [code, setCode] = useState("");
  const finish = useMutation({
    mutationFn: () => api.post(`${V1}/me/mfa/totp/finish`, { enroll_id: begin.data!.enroll_id, code }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["me"] });
      void qc.invalidateQueries({ queryKey: keys.me });
      toast(t("profile.totpAdded"), { icon: "shield" });
      onClose();
    },
  });
  return (
    <Dialog
      wide
      title={t("profile.addTotp")}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="primary" disabled={code.length < 6 || !begin.data} busy={finish.isPending} onClick={() => finish.mutate()}>{t("login.verify")}</Button>
        </>
      }
    >
      {begin.isError && <Notice tone="err">{isApiError(begin.error) ? begin.error.message : t("common.error")}</Notice>}
      {finish.isError && <Notice tone="err">{isApiError(finish.error) ? finish.error.message : t("profile.wrongCode")}</Notice>}
      {begin.data ? (
        <div className={s.totp}>
          <QrCode value={begin.data.otpauth_url} label={t("profile.qrLabel")} />
          <div className="stack">
            <p>{t("profile.totpScan")}</p>
            <div>
              <div className="label">{t("profile.totpManual")}</div>
              <div className={s.secret}>{begin.data.secret.replace(/(.{4})/g, "$1 ").trim()}</div>
            </div>
            <LabeledInput label={t("login.totp")} className={s.code} mono inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 8))} placeholder="123456" data-autofocus />
          </div>
        </div>
      ) : (
        <SkeletonRows rows={3} h={50} />
      )}
    </Dialog>
  );
}

function PasskeyDialog({ t, onClose }: { t: TFunc; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const m = useMutation({
    mutationFn: async () => {
      const begin = await api.post<Record<string, unknown> & { flow_id: string }>(`${V1}/me/mfa/webauthn/begin`);
      const credential = await createCredential(begin);
      await api.post(`${V1}/me/mfa/webauthn/finish`, { flow_id: begin.flow_id, name, credential });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["me"] });
      toast(t("profile.passkeyAdded"), { icon: "passkey" });
      onClose();
    },
  });
  return (
    <Dialog
      title={t("profile.addPasskey")}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="primary" icon="passkey" disabled={!name} busy={m.isPending} onClick={() => m.mutate()}>{t("profile.register")}</Button>
        </>
      }
    >
      <p>{t("profile.passkeyBody")}</p>
      {m.isError && <Notice tone="err">{isApiError(m.error) ? m.error.message : m.error instanceof DOMException ? t("login.passkeyCancelled") : t("common.error")}</Notice>}
      <LabeledInput label={t("common.name")} value={name} onChange={(e) => setName(e.target.value)} placeholder={t("profile.passkeyNamePh")} data-autofocus />
    </Dialog>
  );
}

const SCOPES = ["read", "targets:write", "policies:write", "users:write", "audit:read", "audit:export", "cli"];

function Tokens({ t }: { t: TFunc }) {
  const qc = useQueryClient();
  const list = useQuery(q.tokens());
  const [create, setCreate] = useState(false);
  const del = useMutation({
    mutationFn: (tok: ApiToken) => api.del(`${V1}/me/tokens/${tok.id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["me", "tokens"] });
      toast(t("profile.tokenRevoked"));
    },
  });
  return (
    <Card className={s.full}>
      <CardHeader title={t("profile.tokens")}>
        <Button size="sm" icon="plus" onClick={() => setCreate(true)}>{t("profile.newToken")}</Button>
      </CardHeader>
      {list.isPending ? (
        <CardBody><SkeletonRows rows={2} h={40} /></CardBody>
      ) : (list.data ?? []).length === 0 ? (
        <Empty title={t("profile.noTokens")} icon="key">{t("profile.noTokensBody")}</Empty>
      ) : (
        <div className={s.list}>
          {(list.data ?? []).map((tok) => (
            <div key={tok.id} className={s.item}>
              <Icon name="key" className="subtle" />
              <div>
                <div className="row">
                  <b>{tok.name}</b>
                  {tok.scopes.map((x) => <Tag key={x} k={x} />)}
                </div>
                <div className={s.meta}>
                  {tok.created_at && <span>{t("common.created")} {when(tok.created_at)}</span>}
                  <span>{t("common.expires")} {tok.expires_at ? when(tok.expires_at) : t("common.never")}</span>
                  <span>{t("common.lastUsed")} {tok.last_used_at ? relative(tok.last_used_at) : t("common.never")}</span>
                </div>
              </div>
              <Button size="sm" variant="danger" onClick={() => del.mutate(tok)} busy={del.isPending && del.variables?.id === tok.id}>{t("tickets.revoke")}</Button>
            </div>
          ))}
        </div>
      )}
      {create && <NewToken t={t} onClose={() => setCreate(false)} />}
    </Card>
  );
}

function NewToken({ t, onClose }: { t: TFunc; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<string[]>(["read"]);
  const [expires, setExpires] = useState("2160h");
  const [secret, setSecret] = useState<string | null>(null);
  const [ack, setAck] = useState(false);
  const m = useMutation({
    mutationFn: () => api.post<{ token: ApiToken; secret: string }>(`${V1}/me/tokens`, { name, scopes, expires_in: expires || undefined }),
    onSuccess: (r) => {
      setSecret(r.secret);
      void qc.invalidateQueries({ queryKey: ["me", "tokens"] });
    },
  });
  if (secret)
    return (
      <Dialog title={t("profile.tokenCreated")} onClose={() => ack && onClose()} closable={ack} footer={<Button variant="primary" disabled={!ack} onClick={onClose}>{t("common.done")}</Button>}>
        <Notice tone="warn" icon="key" title={t("tickets.once")}>{t("profile.tokenOnce")}</Notice>
        <CommandChip command={secret} prompt="" />
        <CommandChip command={`curl -H "Authorization: Bearer $FERRET_TOKEN" ${location.origin}/api/v1/me`} />
        <Checkbox checked={ack} onChange={setAck}>{t("profile.tokenAck")}</Checkbox>
      </Dialog>
    );
  return (
    <Dialog
      title={t("profile.newToken")}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="primary" disabled={!name || !scopes.length} busy={m.isPending} onClick={() => m.mutate()}>{t("common.create")}</Button>
        </>
      }
    >
      <p>{t("profile.tokenBody")}</p>
      {m.isError && <Notice tone="err">{isApiError(m.error) ? m.error.message : t("common.error")}</Notice>}
      <LabeledInput label={t("common.name")} value={name} onChange={(e) => setName(e.target.value)} placeholder="terraform" data-autofocus />
      <Field label={t("profile.scopes")}>
        <div className={s.scopes}>
          {SCOPES.map((x) => (
            <Checkbox key={x} checked={scopes.includes(x)} onChange={(v) => setScopes((o) => (v ? [...o, x] : o.filter((y) => y !== x)))}>
              <code>{x}</code>
            </Checkbox>
          ))}
        </div>
      </Field>
      <Field label={t("common.expires")} htmlFor="tok-exp">
        <Select id="tok-exp" value={expires} onChange={(e) => setExpires(e.target.value)}>
          <option value="720h">{t("profile.days", { n: 30 })}</option>
          <option value="2160h">{t("profile.days", { n: 90 })}</option>
          <option value="8760h">{t("profile.days", { n: 365 })}</option>
          <option value="">{t("common.never")}</option>
        </Select>
      </Field>
    </Dialog>
  );
}
