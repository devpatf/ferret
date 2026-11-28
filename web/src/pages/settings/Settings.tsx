import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./settings.module.css";
import { usePageTitle } from "../../app/title";
import { useSession } from "../../app/session";
import { api, isApiError, isProposal } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { NtfyConfig, Proposal, ProposalAccepted, SettingsMap, SinkConfig, WebhookConfig } from "../../api/types";
import { useT, type TFunc } from "../../i18n";
import { Badge, Button, Card, CardBody, CardHeader, CommandChip, Dialog, Empty, Field, Icon, LabeledInput, Notice, PageHeader, Select, SkeletonRows, Switch, Textarea, Who, toast } from "../../ui";
import { relative, when } from "../../lib/fmt";

type Gate = (before: unknown, after: unknown) => boolean;
/** docs/contracts.md §6: which changes need a second approval when dual control is on */
const GATED: Record<string, Gate> = {
  "security.sso_only": (b, a) => b === true && a === false,
  "security.dual_control": (b, a) => b === true && a === false,
  "security.admins_view_recordings": (b, a) => b !== true && a === true,
  "security.require_same_ip": (b, a) => b === true && a === false,
  "security.browser_login": (b, a) => b !== true && a === true,
  "retention.recordings_days": (b, a) => Number(a) < Number(b),
  "retention.audit_days": (b, a) => Number(a) < Number(b),
  "audit.sinks": () => true,
  "audit.tsa_url": (b, a) => !!b && a !== b,
  "notify.webhooks": () => true,
  "notify.ntfy": () => true,
};

const SECURITY = ["security.sso_only", "security.dual_control", "security.admins_view_recordings", "security.require_same_ip", "security.browser_login"] as const;


function useSettingMutation() {
  const qc = useQueryClient();
  const t = useT();
  return useMutation({
    mutationFn: (patch: SettingsMap) => api.patch<SettingsMap | ProposalAccepted>(`${V1}/settings`, patch),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["settings"] });
      void qc.invalidateQueries({ queryKey: ["dual-control"] });
      if (!isProposal(r)) toast(t("settings.saved"));
    },
    onError: (e) => toast(isApiError(e) ? e.message : t("common.error"), { icon: "x", tone: "err" }),
  });
}

export default function Settings() {
  const t = useT();
  usePageTitle(t("nav.settings"));
  const { admin } = useSession();
  const settings = useQuery({ ...q.settings(), enabled: admin });
  const proposals = useQuery(q.dualControl());
  const pending = useMemo(() => new Map((proposals.data ?? []).filter((p) => p.status === "pending").map((p) => [p.key, p])), [proposals.data]);
  if (!admin)
    // auditors decide dual-control proposals (the second pair of eyes) but change nothing else
    return (
      <>
        <PageHeader title={t("nav.settings")} description={t("settings.leadAuditor")} />
        <DualControl proposals={proposals.data ?? []} loading={proposals.isPending} t={t} />
      </>
    );
  const toc: [string, string][] = [
    ["security", t("settings.security")],
    ["dual", t("settings.dual")],
    ["retention", t("settings.retention")],
    ["sinks", t("settings.sinks")],
    ["tsa", t("settings.tsa")],
    ["notify", t("settings.notify")],
    ["ssh", t("settings.ssh")],
    ["ca", t("settings.ca")],
  ];
  return (
    <>
      <PageHeader title={t("nav.settings")} description={t("settings.lead")} />
      {settings.isPending ? (
        <SkeletonRows rows={6} h={60} />
      ) : settings.isError ? (
        <Notice tone="err">{settings.error.message}</Notice>
      ) : (
        <div className={s.layout}>
          <nav className={s.toc} aria-label={t("settings.sections")}>
            {toc.map(([id, label]) => (
              <a key={id} href={`#${id}`}>
                {label}
              </a>
            ))}
          </nav>
          <div className={s.sections}>
            <Security st={settings.data} pending={pending} t={t} />
            <DualControl proposals={proposals.data ?? []} loading={proposals.isPending} t={t} />
            <Retention st={settings.data} pending={pending} t={t} />
            <Sinks pending={pending.get("audit.sinks")} t={t} />
            <Tsa st={settings.data} t={t} />
            <Notify st={settings.data} t={t} />
            <SshBanner st={settings.data} t={t} />
            <CaKeys t={t} />
          </div>
        </div>
      )}
    </>
  );
}

function Section({ id, title, sub, children, actions }: { id: string; title: ReactNode; sub?: ReactNode; children: ReactNode; actions?: ReactNode }) {
  return (
    <Card as="section" className={s.section} id={id} aria-labelledby={`${id}-h`}>
      <CardHeader title={title} id={`${id}-h`}>
        <span className="row">
          {sub && <span className="subtle small">{sub}</span>}
          {actions}
        </span>
      </CardHeader>
      {children}
    </Card>
  );
}

function PendingBadge({ p, t }: { p?: Proposal; t: TFunc }) {
  if (!p) return null;
  return (
    <Badge tone="warn" icon="users" title={t("settings.pendingBy", { user: p.proposer_name })}>
      {t("settings.pending")}
    </Badge>
  );
}

function GateChip({ k, t }: { k: string; t: TFunc }) {
  if (!GATED[k]) return null;
  return (
    <Badge icon="users" title={t(`settings.gate.${k}`)}>
      {t("settings.fourEyes")}
    </Badge>
  );
}

function Security({ st, pending, t }: { st: SettingsMap; pending: Map<string, Proposal>; t: TFunc }) {
  const m = useSettingMutation();
  return (
    <Section id="security" title={t("settings.security")}>
      <div className={s.rows}>
        {SECURITY.map((k) => (
          <div key={k} className={s.srow}>
            <Switch checked={st[k] === true} disabled={m.isPending && m.variables && k in m.variables} onChange={(v) => m.mutate({ [k]: v })} label={t(`settings.k.${k}`)} description={t(`settings.d.${k}`)} />
            <span className={s.srowMeta}>
              <GateChip k={k} t={t} />
              <PendingBadge p={pending.get(k)} t={t} />
            </span>
          </div>
        ))}
      </div>
    </Section>
  );
}

function Retention({ st, pending, t }: { st: SettingsMap; pending: Map<string, Proposal>; t: TFunc }) {
  const m = useSettingMutation();
  const [rec, setRec] = useState(String(st["retention.recordings_days"] ?? 90));
  const [aud, setAud] = useState(String(st["retention.audit_days"] ?? 365));
  useEffect(() => {
    setRec(String(st["retention.recordings_days"] ?? 90));
    setAud(String(st["retention.audit_days"] ?? 365));
  }, [st]);
  const changed: SettingsMap = {};
  if (Number(rec) !== st["retention.recordings_days"]) changed["retention.recordings_days"] = Number(rec);
  if (Number(aud) !== st["retention.audit_days"]) changed["retention.audit_days"] = Number(aud);
  const shortening = Object.entries(changed).some(([k, v]) => GATED[k]?.(st[k], v));
  return (
    <Section id="retention" title={t("settings.retention")} sub={t("settings.retentionSub")}>
      <CardBody>
        <div className="stack">
          <div className={s.inline}>
            <LabeledInput label={t("settings.k.retention.recordings_days")} type="number" min={1} value={rec} onChange={(e) => setRec(e.target.value)} />
            <LabeledInput label={t("settings.k.retention.audit_days")} type="number" min={1} value={aud} onChange={(e) => setAud(e.target.value)} />
            <div>
              <Button variant="primary" disabled={!Object.keys(changed).length} busy={m.isPending} onClick={() => m.mutate(changed)}>
                {t("common.save")}
              </Button>
            </div>
          </div>
          <div className="row">
            <PendingBadge p={pending.get("retention.recordings_days")} t={t} />
            <PendingBadge p={pending.get("retention.audit_days")} t={t} />
          </div>
          {shortening && st["security.dual_control"] === true && <Notice tone="warn" icon="users">{t("settings.shortenGated")}</Notice>}
          <p className="small muted">{t("settings.retentionHelp")}</p>
        </div>
      </CardBody>
    </Section>
  );
}

/** Sink options per kind (docs/audit-format.md §6); secret fields are stored as "<field>_enc". */
const SINK_FIELDS: Record<string, { key: string; secret?: boolean; type?: "bool" | "number" | "select" | "pem"; options?: string[] }[]> = {
  syslog: [{ key: "address" }, { key: "server_name" }, { key: "ca_pem", type: "pem" }, { key: "client_cert_pem", type: "pem" }, { key: "client_key_pem", secret: true }, { key: "hostname" }, { key: "app_name" }, { key: "facility", type: "number" }],
  webhook: [{ key: "url" }, { key: "secret", secret: true }, { key: "ca_pem", type: "pem" }],
  file: [{ key: "path" }, { key: "heartbeat", type: "bool" }],
  s3: [{ key: "endpoint" }, { key: "region" }, { key: "bucket" }, { key: "prefix" }, { key: "access_key" }, { key: "secret_key", secret: true }, { key: "mode", type: "select", options: ["COMPLIANCE", "GOVERNANCE"] }, { key: "retention_days", type: "number" }, { key: "segment_seconds", type: "number" }, { key: "insecure", type: "bool" }, { key: "heartbeat", type: "bool" }],
};

function Sinks({ pending, t }: { pending?: Proposal; t: TFunc }) {
  const qc = useQueryClient();
  const sinks = useQuery(q.sinks());
  const [draft, setDraft] = useState<SinkConfig[] | null>(null);
  const [edit, setEdit] = useState<{ i: number; sink: SinkConfig } | null>(null);
  const list = draft ?? sinks.data ?? [];
  const save = useMutation({
    mutationFn: () => api.put<SinkConfig[] | ProposalAccepted>(`${V1}/audit/sinks`, list),
    onSuccess: (r) => {
      setDraft(null);
      void qc.invalidateQueries({ queryKey: ["sinks-config"] });
      void qc.invalidateQueries({ queryKey: ["dual-control"] });
      void qc.invalidateQueries({ queryKey: ["integrity"] });
      if (!isProposal(r)) toast(t("settings.saved"));
    },
  });
  return (
    <Section
      id="sinks"
      title={t("settings.sinks")}
      sub={t("settings.sinksSub")}
      actions={
        <>
          <GateChip k="audit.sinks" t={t} />
          <PendingBadge p={pending} t={t} />
        </>
      }
    >
      {sinks.isPending ? (
        <CardBody>
          <SkeletonRows rows={2} h={40} />
        </CardBody>
      ) : list.length === 0 ? (
        <Empty title={t("integrity.noSinks")} icon="layers">
          {t("integrity.noSinksBody")}
        </Empty>
      ) : (
        <div>
          {list.map((x, i) => (
            <div key={x.id || i} className={s.sinkRow}>
              <Icon name={x.kind === "s3" ? "layers" : x.kind === "webhook" ? "globe" : x.kind === "file" ? "file" : "list"} className="subtle" />
              <div>
                <b>{x.name || x.id}</b> <span className="subtle small mono">{x.kind}</span>
                <div className="row small muted">
                  {x.required && <Badge tone="accent">{t("integrity.required")}</Badge>}
                  {!x.enabled && <Badge>{t("common.disabled")}</Badge>}
                  <span className="mono">{String(x.options?.url ?? x.options?.address ?? x.options?.bucket ?? x.options?.path ?? "")}</span>
                </div>
              </div>
              <Button size="sm" variant="ghost" icon="edit" onClick={() => setEdit({ i, sink: structuredClone(x) })}>
                {t("common.edit")}
              </Button>
            </div>
          ))}
        </div>
      )}
      <CardBody>
        <div className="row">
          <Button icon="plus" onClick={() => setEdit({ i: -1, sink: { id: "", kind: "syslog", name: "", required: false, enabled: true, options: {} } })}>
            {t("settings.addSink")}
          </Button>
          {draft && (
            <>
              <span className="grow" />
              <Button onClick={() => setDraft(null)}>{t("common.cancel")}</Button>
              <Button variant="primary" busy={save.isPending} onClick={() => save.mutate()}>
                {t("settings.saveSinks")}
              </Button>
            </>
          )}
        </div>
        {draft && <p className="small muted" style={{ marginTop: 10 }}>{t("settings.sinksUnsaved")}</p>}
        {save.isError && <Notice tone="err">{isApiError(save.error) ? save.error.message : t("common.error")}</Notice>}
      </CardBody>
      {edit && (
        <SinkDialog
          sink={edit.sink}
          isNew={edit.i < 0}
          t={t}
          onClose={() => setEdit(null)}
          onRemove={() => {
            setDraft(list.filter((_, k) => k !== edit.i));
            setEdit(null);
          }}
          onSave={(sk) => {
            const n = [...list];
            if (edit.i < 0) n.push(sk);
            else n[edit.i] = sk;
            setDraft(n);
            setEdit(null);
          }}
        />
      )}
    </Section>
  );
}

function SinkDialog({ sink, isNew, t, onClose, onSave, onRemove }: { sink: SinkConfig; isNew: boolean; t: TFunc; onClose: () => void; onSave: (s: SinkConfig) => void; onRemove: () => void }) {
  const [x, setX] = useState<SinkConfig>(sink);
  const fields = SINK_FIELDS[x.kind] ?? [];
  const opt = (k: string, v: unknown) => setX((o) => ({ ...o, options: { ...o.options, [k]: v } }));
  return (
    <Dialog
      wide
      title={isNew ? t("settings.addSink") : t("settings.editSink", { name: sink.name || sink.id })}
      onClose={onClose}
      footer={
        <>
          {!isNew && (
            <Button variant="ghost" icon="trash" onClick={onRemove}>
              {t("common.remove")}
            </Button>
          )}
          <span className="grow" />
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="primary" disabled={!x.name} onClick={() => onSave({ ...x, id: x.id || x.name.toLowerCase().replace(/[^a-z0-9]+/g, "-") })}>
            {t("common.done")}
          </Button>
        </>
      }
    >
      <div className="row" style={{ alignItems: "flex-end" }}>
        <Field label={t("integrity.kind")} htmlFor="sk-kind">
          <Select id="sk-kind" value={x.kind} onChange={(e) => setX((o) => ({ ...o, kind: e.target.value, options: {} }))} disabled={!isNew}>
            {Object.keys(SINK_FIELDS).map((k) => <option key={k}>{k}</option>)}
          </Select>
        </Field>
        <LabeledInput label={t("common.name")} value={x.name} onChange={(e) => setX((o) => ({ ...o, name: e.target.value }))} placeholder="SIEM syslog" />
      </div>
      <Switch checked={x.required} onChange={(v) => setX((o) => ({ ...o, required: v }))} label={t("settings.sinkRequired")} description={t("settings.sinkRequiredHint")} />
      <Switch checked={x.enabled} onChange={(v) => setX((o) => ({ ...o, enabled: v }))} label={t("cfgTargets.enabled")} />
      {fields.map((f) =>
        f.type === "bool" ? (
          <Switch key={f.key} checked={x.options[f.key] === true} onChange={(v) => opt(f.key, v)} label={f.key} />
        ) : f.type === "select" ? (
          <Field key={f.key} label={f.key} htmlFor={`sk-${f.key}`}>
            <Select id={`sk-${f.key}`} value={String(x.options[f.key] ?? f.options![0])} onChange={(e) => opt(f.key, e.target.value)}>
              {f.options!.map((o) => <option key={o}>{o}</option>)}
            </Select>
          </Field>
        ) : f.type === "pem" ? (
          <Field key={f.key} label={f.key} htmlFor={`sk-${f.key}`}>
            <Textarea id={`sk-${f.key}`} mono rows={3} value={String(x.options[f.key] ?? "")} onChange={(e) => opt(f.key, e.target.value || undefined)} placeholder="-----BEGIN CERTIFICATE-----" spellCheck={false} />
          </Field>
        ) : f.secret ? (
          <LabeledInput
            key={f.key}
            label={f.key}
            type="password"
            autoComplete="new-password"
            value={String(x.options[f.key] ?? "")}
            onChange={(e) => opt(f.key, e.target.value || undefined)}
            hint={x.options[`${f.key}_enc`] ? t("settings.secretStored") : t("cfgTargets.secretHint")}
          />
        ) : (
          <LabeledInput key={f.key} label={f.key} mono type={f.type === "number" ? "number" : "text"} value={String(x.options[f.key] ?? "")} onChange={(e) => opt(f.key, e.target.value === "" ? undefined : f.type === "number" ? Number(e.target.value) : e.target.value)} />
        ),
      )}
    </Dialog>
  );
}

function Tsa({ st, t }: { st: SettingsMap; t: TFunc }) {
  const m = useSettingMutation();
  const [v, setV] = useState(String(st["audit.tsa_url"] ?? ""));
  return (
    <Section id="tsa" title={t("settings.tsa")} sub={t("settings.tsaSub")}>
      <CardBody>
        <div className={s.inline}>
          <LabeledInput label="audit.tsa_url" mono value={v} onChange={(e) => setV(e.target.value)} placeholder="https://tsa.example.com" className={s.wide} />
          <div>
            <Button variant="primary" disabled={v === (st["audit.tsa_url"] ?? "")} busy={m.isPending} onClick={() => m.mutate({ "audit.tsa_url": v })}>
              {t("common.save")}
            </Button>
          </div>
        </div>
        <p className="small muted" style={{ marginTop: 10 }}>{t("settings.tsaHelp")}</p>
      </CardBody>
    </Section>
  );
}

/** Write form of a stored webhook: no "secret" field, so the server keeps the stored secret. */
const hookOut = (h: WebhookConfig): WebhookConfig => ({ id: h.id, url: h.url, events: h.events });

const NOTIFY_EVENTS = ["auth.breakglass", "audit.verify.result", "audit.sink.lag", "request.created", "hostkey.mismatch", "auth.approval", "dualcontrol"];

function Notify({ st, t }: { st: SettingsMap; t: TFunc }) {
  const m = useSettingMutation();
  const hooks = (st["notify.webhooks"] as WebhookConfig[] | undefined) ?? [];
  const ntfy = (st["notify.ntfy"] as NtfyConfig | null | undefined) ?? null;
  const [addHook, setAddHook] = useState(false);
  const [n, setN] = useState<NtfyConfig>(ntfy ?? { url: "", topic: "" });
  const [token, setToken] = useState("");
  return (
    <Section id="notify" title={t("settings.notify")} sub={t("settings.notifySub")}>
      <CardBody>
        <div className="stack">
          <div className="label">{t("settings.webhooks")}</div>
          {hooks.length === 0 && <span className="muted small">{t("settings.noHooks")}</span>}
          <div>
            {hooks.map((h) => (
              <div key={h.id} className={s.hookRow}>
                <div>
                  <code>{h.url}</code>
                  <div className="small subtle">{h.events.join(", ")}</div>
                </div>
                <Button size="sm" variant="ghost" icon="trash" aria-label={t("common.remove")} onClick={() => m.mutate({ "notify.webhooks": hooks.filter((x) => x.id !== h.id).map(hookOut) })} />
              </div>
            ))}
          </div>
          <div>
            <Button icon="plus" onClick={() => setAddHook(true)}>{t("settings.addHook")}</Button>
          </div>
          <div className="label" style={{ marginTop: 10 }}>ntfy</div>
          <div className={s.inline}>
            <LabeledInput label="URL" mono value={n.url} onChange={(e) => setN((o) => ({ ...o, url: e.target.value }))} placeholder="https://ntfy.example.com" />
            <LabeledInput label={t("settings.topic")} mono value={n.topic} onChange={(e) => setN((o) => ({ ...o, topic: e.target.value }))} placeholder="ferret-alerts" />
            <LabeledInput label={t("settings.token")} type="password" autoComplete="new-password" value={token} onChange={(e) => setToken(e.target.value)} hint={ntfy?.token_set ? t("settings.secretStored") : undefined} />
            <div>
              <Button variant="primary" busy={m.isPending} onClick={() => m.mutate({ "notify.ntfy": n.url ? { url: n.url, topic: n.topic, ...(token ? { token } : {}) } : null })}>
                {t("common.save")}
              </Button>
            </div>
          </div>
        </div>
      </CardBody>
      {addHook && <HookDialog t={t} onClose={() => setAddHook(false)} onSave={(h) => m.mutate({ "notify.webhooks": [...hooks.map(hookOut), h] }, { onSuccess: () => setAddHook(false) })} />}
    </Section>
  );
}

function HookDialog({ t, onClose, onSave }: { t: TFunc; onClose: () => void; onSave: (h: WebhookConfig) => void }) {
  const [url, setUrl] = useState("");
  const [secret, setSecret] = useState("");
  const [events, setEvents] = useState<string[]>(["auth.breakglass", "audit.verify.result"]);
  return (
    <Dialog
      title={t("settings.addHook")}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="primary" disabled={!url.startsWith("https://") || !events.length} onClick={() => onSave({ id: "wh_" + Date.now().toString(36), url, secret: secret || undefined, events })}>
            {t("common.add")}
          </Button>
        </>
      }
    >
      <LabeledInput label="URL" mono value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://hooks.example.com/ferret" data-autofocus hint={t("settings.httpsOnly")} />
      <LabeledInput label={t("settings.hmacSecret")} type="password" autoComplete="new-password" value={secret} onChange={(e) => setSecret(e.target.value)} hint={t("cfgTargets.secretHint")} />
      <Field label={t("settings.events")}>
        <div className="row">
          {NOTIFY_EVENTS.map((ev) => (
            <label key={ev} className="row small" style={{ gap: 6 }}>
              <input type="checkbox" checked={events.includes(ev)} onChange={(e) => setEvents((x) => (e.target.checked ? [...x, ev] : x.filter((y) => y !== ev)))} />
              <code>{ev}</code>
            </label>
          ))}
        </div>
      </Field>
    </Dialog>
  );
}

function SshBanner({ st, t }: { st: SettingsMap; t: TFunc }) {
  const m = useSettingMutation();
  const [v, setV] = useState(String(st["ssh.banner"] ?? ""));
  return (
    <Section id="ssh" title={t("settings.ssh")}>
      <CardBody>
        <div className="stack">
          <Field label={t("settings.banner")} hint={t("settings.bannerHint")} htmlFor="ssh-banner">
            <Textarea id="ssh-banner" mono value={v} onChange={(e) => setV(e.target.value)} rows={3} />
          </Field>
          <div>
            <Button variant="primary" disabled={v === (st["ssh.banner"] ?? "")} busy={m.isPending} onClick={() => m.mutate({ "ssh.banner": v })}>
              {t("common.save")}
            </Button>
          </div>
        </div>
      </CardBody>
    </Section>
  );
}

function CaKeys({ t }: { t: TFunc }) {
  const qc = useQueryClient();
  const ca = useQuery(q.ca());
  const [rotate, setRotate] = useState<"user" | "host" | "target" | null>(null);
  const rot = useMutation({
    mutationFn: (which: string) => api.post(`${V1}/ca/rotate`, { which }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["ca"] });
      toast(t("settings.rotated"), { icon: "key" });
      setRotate(null);
    },
  });
  const rows: ["user" | "host" | "target", string | undefined][] = [
    ["user", ca.data?.user_ca],
    ["host", ca.data?.host_ca],
    ["target", ca.data?.target_ca],
  ];
  return (
    <Section id="ca" title={t("settings.ca")} sub={t("settings.caSub")}>
      {ca.isPending ? (
        <CardBody>
          <SkeletonRows rows={3} h={40} />
        </CardBody>
      ) : ca.isError ? (
        <CardBody>
          <Notice tone="err">{ca.error.message}</Notice>
        </CardBody>
      ) : (
        <div>
          {rows.map(([which, key]) => (
            <div key={which} className={s.caRow}>
              <div className={s.caHead}>
                <Icon name="key" className="subtle" />
                <h3>{t(`settings.ca.${which}`)}</h3>
                <Button size="sm" variant="ghost" icon="refresh" onClick={() => setRotate(which)}>
                  {t("settings.rotate")}
                </Button>
              </div>
              <span className="small muted">{t(`settings.caHint.${which}`)}</span>
              <CommandChip command={key ?? ""} prompt="" />
            </div>
          ))}
          <div className={s.caRow}>
            <div className={s.caHead}>
              <Icon name="file" className="subtle" />
              <h3>known_hosts</h3>
            </div>
            <CommandChip command={ca.data.known_hosts_line} prompt="" />
          </div>
        </div>
      )}
      {rotate && (
        <Dialog
          title={t("settings.rotateTitle", { which: t(`settings.ca.${rotate}`) })}
          onClose={() => setRotate(null)}
          footer={
            <>
              <Button onClick={() => setRotate(null)}>{t("common.cancel")}</Button>
              <Button variant="danger-solid" icon="refresh" busy={rot.isPending} onClick={() => rot.mutate(rotate)}>
                {t("settings.rotate")}
              </Button>
            </>
          }
        >
          <p>{t(`settings.rotateBody.${rotate}`)}</p>
          {rot.isError && <Notice tone="err">{isApiError(rot.error) ? rot.error.message : t("common.error")}</Notice>}
        </Dialog>
      )}
    </Section>
  );
}

/** Proposal keys: setting keys, or "<kind>:<id>" for privileged changes of users and groups. */
function proposalKind(key: string): string {
  const k = key.slice(0, key.indexOf(":") + 1);
  return { "user.roles:": "userRoles", "user.password:": "password", "group.roles:": "groupRoles", "group.members:": "groupMembers", "user.delete:": "userDelete", "group.delete:": "groupDelete" }[k] ?? "setting";
}

function DualControl({ proposals, loading, t }: { proposals: Proposal[]; loading: boolean; t: TFunc }) {
  const qc = useQueryClient();
  const { me } = useSession();
  const decide = useMutation({
    mutationFn: ({ id, ok }: { id: string; ok: boolean }) => api.post(`${V1}/dual-control/${id}/${ok ? "approve" : "reject"}`),
    onSuccess: (_r, v) => {
      void qc.invalidateQueries({ queryKey: ["dual-control"] });
      void qc.invalidateQueries({ queryKey: ["settings"] });
      void qc.invalidateQueries({ queryKey: ["sinks-config"] });
      toast(v.ok ? t("settings.approvedChange") : t("settings.rejectedChange"), { icon: v.ok ? "check" : "x" });
    },
    onError: (e) => toast(isApiError(e) ? e.message : t("common.error"), { icon: "x", tone: "err" }),
  });
  const open = proposals.filter((p) => p.status === "pending");
  const fmt = (v: unknown): string =>
    v === null || v === undefined ? "—" : Array.isArray(v) ? (v.length ? v.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(", ") : t("settings.none")) : typeof v === "object" ? JSON.stringify(v).slice(0, 80) : String(v);
  return (
    <Section id="dual" title={t("settings.dual")} sub={t("settings.dualSub")}>
      {loading ? (
        <CardBody>
          <SkeletonRows rows={2} h={40} />
        </CardBody>
      ) : open.length === 0 ? (
        <CardBody>
          <span className="muted small">{t("settings.noProposals")}</span>
        </CardBody>
      ) : (
        <div>
          {open.map((p) => {
            const mine = p.proposer_id === me.user.id;
            return (
              <div key={p.id} className={s.prop}>
                <div>
                  <div className="row">
                    {p.change?.subject ? <b>{t(`settings.pk.${proposalKind(p.key)}`, { subject: p.change.subject })}</b> : <code>{p.key}</code>}
                    <Badge tone="warn" icon="users">{t("settings.pending")}</Badge>
                  </div>
                  {proposalKind(p.key) !== "password" && (
                    <div className={s.diff}>
                      <span className={s.before}>{fmt(p.change?.before)}</span>
                      <Icon name="arrow" className="subtle" />
                      <span className={s.after}>{p.change?.after === null && proposalKind(p.key).endsWith("delete") ? t("settings.deleted") : fmt(p.change?.after)}</span>
                    </div>
                  )}
                  {proposalKind(p.key) !== "userRoles" && (p.change?.staff_changes ?? []).length > 0 && (
                    <ul className={s.staff} aria-label={t("settings.staffChanges")}>
                      {p.change!.staff_changes!.map((c) => (
                        <li key={c.user_id}>
                          <Who name={c.name} />
                          <span className={s.diff}>
                            <span className={s.before}>{fmt(c.before)}</span>
                            <Icon name="arrow" className="subtle" />
                            <span className={s.after}>{fmt(c.after)}</span>
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                  <div className="small muted row" style={{ marginTop: 6 }}>
                    <Who name={p.proposer_name} /> · {when(p.created_at)} · {relative(p.created_at)} · {t("settings.expires", { time: relative(p.expires_at) })}
                    {p.reason && <> · “{p.reason}”</>}
                  </div>
                </div>
                <div className="row">
                  {mine ? (
                    <span className="small subtle">{t("settings.ownProposal")}</span>
                  ) : (
                    <>
                      <Button size="sm" variant="primary" icon="check" busy={decide.isPending && decide.variables?.id === p.id && decide.variables.ok} onClick={() => decide.mutate({ id: p.id, ok: true })}>
                        {t("settings.approve")}
                      </Button>
                      <Button size="sm" variant="danger" busy={decide.isPending && decide.variables?.id === p.id && !decide.variables.ok} onClick={() => decide.mutate({ id: p.id, ok: false })}>
                        {t("settings.reject")}
                      </Button>
                    </>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </Section>
  );
}

