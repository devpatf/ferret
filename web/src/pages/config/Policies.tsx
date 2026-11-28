import { useEffect, useMemo, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./config.module.css";
import { usePageTitle } from "../../app/title";
import { api, isApiError } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { Decision, Policy, SimulateRequest, User } from "../../api/types";
import { useT, type TFunc } from "../../i18n";
import { Badge, Button, Card, CardHeader, Dialog, DecisionBox, Drawer, Empty, ExplainPath, Field, Icon, Input, LabeledInput, Notice, PageHeader, Segmented, Select, SectionHeader, SkeletonRows, Switch, Tag, cx, toast, type Step } from "../../ui";
import { bytes, humanDuration } from "../../lib/fmt";
import { ListInput, listToTags, tagsToList } from "./common";

export default function CfgPolicies() {
  const t = useT();
  usePageTitle(t("nav.policies"));
  const policies = useQuery(q.policies());
  const [edit, setEdit] = useState<Policy | "new" | null>(null);
  const [hl, setHl] = useState<string | null>(null);
  const sorted = useMemo(() => [...(policies.data ?? [])].sort((a, b) => b.priority - a.priority || a.name.localeCompare(b.name)), [policies.data]);
  return (
    <>
      <PageHeader title={t("nav.policies")} description={t("pol.lead")} actions={<Button variant="primary" icon="plus" onClick={() => setEdit("new")}>{t("pol.new")}</Button>} />
      <div className={s.polGrid}>
        <div>
          <SectionHeader first title={t("pol.rules")} sub={t("pol.rulesSub")} />
          {policies.isPending ? (
            <SkeletonRows rows={4} h={90} />
          ) : policies.isError ? (
            <Notice tone="err">{policies.error.message}</Notice>
          ) : sorted.length === 0 ? (
            <Card>
              <Empty title={t("pol.empty")} icon="rules" command="ferret apply -f policies.yaml" action={<Button variant="primary" icon="plus" onClick={() => setEdit("new")}>{t("pol.new")}</Button>}>
                {t("pol.emptyBody")}
              </Empty>
            </Card>
          ) : (
            <div className={s.rules}>
              {sorted.map((p) => (
                <RuleCard key={p.id} p={p} hl={hl === p.name} onEdit={() => setEdit(p)} t={t} />
              ))}
              <Card className={s.rule}>
                <div className={s.rh}>
                  <code>default</code>
                  <Badge tone="err">deny</Badge>
                </div>
                <div className={s.sent}>{t("pol.defaultDeny")}</div>
              </Card>
            </div>
          )}
        </div>
        <Simulator onDecision={setHl} />
      </div>
      {edit && <Editor p={edit === "new" ? null : edit} onClose={() => setEdit(null)} />}
    </>
  );
}

function subjectsText(p: Policy, t: TFunc): ReactNode {
  const parts: ReactNode[] = [];
  (p.subjects.groups ?? []).forEach((g) => parts.push(<Tag key={"g" + g} k={g} />));
  (p.subjects.users ?? []).forEach((u) => parts.push(<code key={"u" + u}>{u}</code>));
  (p.subjects.roles ?? []).forEach((r) => parts.push(<Badge key={"r" + r}>{t(`role.${r}`)}</Badge>));
  return parts.length ? <>{parts.reduce<ReactNode[]>((a, x, i) => (i ? [...a, " ", x] : [x]), [])}</> : <span className="subtle">{t("pol.nobody")}</span>;
}

function targetsText(p: Policy, t: TFunc): ReactNode {
  const names = p.targets.names ?? [];
  const tags = Object.entries(p.targets.tags ?? {});
  const out: ReactNode[] = [];
  names.forEach((n) => out.push(n === "*" ? <b key={"n*"}>{t("pol.allTargets")}</b> : <code key={"n" + n}>{n}</code>));
  if (names.length && tags.length) out.push(<span key="or" className="subtle"> {t("pol.or")} </span>);
  tags.forEach(([k, v]) => out.push(<Tag key={"t" + k} k={k} v={v === "*" ? "*" : v} />));
  return out.length ? out.reduce<ReactNode[]>((a, x, i) => (i ? [...a, " ", x] : [x]), []) : <span className="subtle">{t("pol.noTargets")}</span>;
}

function RuleCard({ p, hl, onEdit, t }: { p: Policy; hl: boolean; onEdit: () => void; t: TFunc }) {
  const c = p.conditions ?? {};
  const conds: ReactNode[] = [];
  if (c.require_acr) conds.push(<span key="acr">{t("pol.c.acr", { acr: c.require_acr })}</span>);
  if (c.source_cidrs?.length) conds.push(<span key="cidr">{t("pol.c.source")} {c.source_cidrs.map((x) => <code key={x}>{x} </code>)}</span>);
  if (c.time?.windows?.length) conds.push(<span key="time">{c.time.windows.join(", ")} {c.time.tz}</span>);
  if (c.require_confirm) conds.push(<span key="conf">{t("pol.c.confirm")}</span>);
  if (c.require_audit_delivery) conds.push(<span key="del">{t("pol.c.delivery")}</span>);
  if (c.max_session) conds.push(<span key="max">{t("pol.c.max", { d: c.max_session })}</span>);
  if (c.require_approval) conds.push(<Badge key="appr" tone="warn">{t("pol.c.approval", { n: c.require_approval.count || 1, who: [...(c.require_approval.approvers.groups ?? []), ...(c.require_approval.approvers.users ?? [])].join(", "), d: c.require_approval.max_duration })}</Badge>);
  return (
    <Card className={cx(s.rule, hl && s.hl, !p.enabled && s.off)} data-rule={p.name}>
      <div className={s.rh}>
        <code>{p.name}</code>
        <span className={s.prio}>P{p.priority}</span>
        {p.effect === "deny" ? <Badge tone="err">deny</Badge> : p.enabled ? <Badge tone="ok">{t("common.active")}</Badge> : <Badge>{t("common.disabled")}</Badge>}
        {p.recording?.mode === "metadata" && <Badge icon="file">{t("pol.metaOnly")}</Badge>}
        {p.managed_by === "file" ? <Badge icon="file">{t("common.managedByFile")}</Badge> : null}
        <Button size="sm" variant="ghost" onClick={onEdit}>{p.managed_by === "file" ? t("pol.view") : t("common.edit")}</Button>
      </div>
      <div className={s.sent}>
        {subjectsText(p, t)} {p.effect === "deny" ? t("pol.mayNot") : t("pol.may")} {(p.logins ?? []).map((l, i) => <code key={l}>{i ? ", " : ""}{l === "$user" ? t("pol.ownName") : l}</code>)} {t("pol.on")} {targetsText(p, t)}
        {conds.length > 0 && (
          <>
            <br />
            <span className="subtle">{t("pol.if")}</span> {conds.reduce<ReactNode[]>((a, x, i) => (i ? [...a, <span key={"s" + i} className="subtle"> · </span>, x] : [x]), [])}
          </>
        )}
      </div>
      {p.description && <div className="small subtle">{p.description}</div>}
    </Card>
  );
}

// ---------------- simulator ----------------

const ACTIONS = ["connect", "shell", "exec", "sftp", "local_forward", "remote_forward", "agent_forward"];

function Simulator({ onDecision }: { onDecision: (policy: string | null) => void }) {
  const t = useT();
  const users = useQuery(q.users());
  const targets = useQuery(q.targets());
  const policies = useQuery(q.policies());
  const [params] = useSearchParams();
  const [form, setForm] = useState<SimulateRequest>({ user: "", target: "", login: "root", action: "shell", source_ip: "198.51.100.7" });
  const [at, setAt] = useState("");
  const [result, setResult] = useState<{ d: Decision; req: SimulateRequest; user?: User } | null>(null);
  const [phase, setPhase] = useState(0);
  useEffect(() => {
    if (!form.user && users.data?.length) setForm((f) => ({ ...f, user: users.data!.find((u) => u.status === "active")?.name ?? users.data![0]!.name }));
    if (!form.target && targets.data?.length) setForm((f) => ({ ...f, target: targets.data![0]!.name }));
  }, [users.data, targets.data, form.user, form.target]);
  const logins = useMemo(() => [...new Set((policies.data ?? []).flatMap((p) => p.logins ?? []))].filter((l) => l !== "*"), [policies.data]);
  const sim = useMutation({
    mutationFn: (req: SimulateRequest) => api.post<Decision>(`${V1}/policies/simulate`, req),
    onSuccess: (d, req) => {
      setResult({ d, req, user: users.data?.find((u) => u.name === req.user) });
      setPhase((x) => x + 1);
      onDecision(d.policy ?? null);
    },
  });
  const run = (over?: Partial<SimulateRequest>) => {
    const req: SimulateRequest = { ...form, ...over, at: at ? new Date(at + ":00Z").toISOString() : undefined };
    if (!req.user || !req.target || !req.login) return;
    if (over) setForm((f) => ({ ...f, ...over }));
    sim.mutate(req);
  };
  const presets = useMemo(() => {
    const out: { label: string; v: Partial<SimulateRequest> }[] = [];
    const ps = (policies.data ?? []).filter((p) => p.enabled && p.effect === "allow").slice(0, 3);
    for (const p of ps) {
      const g = p.subjects.groups?.[0];
      const u = (users.data ?? []).find((x) => g && x.groups?.includes(g)) ?? (users.data ?? []).find((x) => p.subjects.users?.includes(x.name));
      const tg = (targets.data ?? []).find((x) => (p.targets.names ?? []).includes(x.name) || (Object.keys(p.targets.tags ?? {}).length > 0 && Object.entries(p.targets.tags ?? {}).every(([k, v]) => k in (x.tags ?? {}) && (v === "*" || x.tags[k] === v))));
      if (u && tg && p.logins?.[0]) out.push({ label: `${u.name} → ${p.logins[0]}@${tg.name}`, v: { user: u.name, login: p.logins[0], target: tg.name } });
    }
    if (out[0]) out.push({ label: `${out[0].v.user} → ${out[0].v.login}@${out[0].v.target} ${t("pol.fromIp", { ip: "203.0.113.99" })}`, v: { ...out[0].v, source_ip: "203.0.113.99" } });
    return out;
  }, [policies.data, users.data, targets.data, t]);
  useEffect(() => {
    if (params.get("simulate")) document.getElementById("sim-user")?.focus();
  }, [params]);

  return (
    <Card className={s.sim}>
      <CardHeader title={t("pol.simulator")}>
        <span className="subtle small">{t("pol.simSub")}</span>
      </CardHeader>
      <div className={s.simB} style={{ padding: 16 }}>
        {presets.length > 0 && (
          <div className={s.presets}>
            <span className="label">{t("pol.try")}</span>
            {presets.map((p, i) => (
              <button key={i} type="button" className={s.fchip} onClick={() => run(p.v)}>
                {p.label}
              </button>
            ))}
          </div>
        )}
        <div className={s.simForm}>
          <Field label={t("pol.user")} htmlFor="sim-user">
            <Select id="sim-user" value={form.user} onChange={(e) => setForm((f) => ({ ...f, user: e.target.value }))}>
              {(users.data ?? []).map((u) => (
                <option key={u.id} value={u.name}>{u.name}</option>
              ))}
            </Select>
          </Field>
          <Field label={t("targets.login")} htmlFor="sim-login">
            <Input id="sim-login" mono list="sim-logins" value={form.login} onChange={(e) => setForm((f) => ({ ...f, login: e.target.value.trim() }))} />
          </Field>
          <datalist id="sim-logins">
            {logins.map((l) => <option key={l} value={l} />)}
          </datalist>
          <Field label={t("session.target")} htmlFor="sim-target">
            <Select id="sim-target" mono value={form.target} onChange={(e) => setForm((f) => ({ ...f, target: e.target.value }))}>
              {(targets.data ?? []).map((x) => <option key={x.id} value={x.name}>{x.name}</option>)}
            </Select>
          </Field>
          <Field label={t("pol.action")} htmlFor="sim-action">
            <Select id="sim-action" mono value={form.action} onChange={(e) => setForm((f) => ({ ...f, action: e.target.value }))}>
              {ACTIONS.map((a) => <option key={a}>{a}</option>)}
            </Select>
          </Field>
          <LabeledInput label={t("pol.sourceIp")} mono value={form.source_ip ?? ""} onChange={(e) => setForm((f) => ({ ...f, source_ip: e.target.value.trim() }))} placeholder="198.51.100.7" />
          <LabeledInput label={t("pol.timeUtc")} type="datetime-local" value={at} onChange={(e) => setAt(e.target.value)} hint={at ? undefined : t("pol.now")} />
          {form.action === "local_forward" && <LabeledInput label={t("pol.fwdDest")} mono value={form.forward_dest ?? ""} onChange={(e) => setForm((f) => ({ ...f, forward_dest: e.target.value }))} placeholder="127.0.0.1:5432" />}
        </div>
        <div>
          <Button variant="primary" icon="sim" busy={sim.isPending} onClick={() => run()}>
            {t("pol.simulate")}
          </Button>
        </div>
        {sim.isError && <Notice tone="err">{isApiError(sim.error) ? sim.error.message : t("common.error")}</Notice>}
        {result && <SimResult key={phase} r={result} t={t} />}
      </div>
    </Card>
  );
}

function SimResult({ r, t }: { r: { d: Decision; req: SimulateRequest; user?: User }; t: TFunc }) {
  const { d, req, user } = r;
  const [done, setDone] = useState(false);
  const steps = useMemo<Step[]>(() => {
    const out: Step[] = [];
    out.push({
      state: "ok",
      title: t("pol.s.identity"),
      detail: (
        <>
          <b>{req.user}</b>
          {user?.groups?.length ? <> · {t("pol.s.groups")} {user.groups.map((g) => <Tag key={g} k={g} />)}</> : null}
          {user?.roles?.length ? <> · {user.roles.map((x) => t(`role.${x}`)).join(", ")}</> : null}
        </>
      ),
    });
    const trace = d.trace ?? [];
    let skip: typeof trace = [];
    const flush = () => {
      if (!skip.length) return;
      out.push({ state: "skip", title: t("pol.s.notApplicable", { n: skip.length }), list: skip.map((x) => ({ state: "skip", text: <><code>{x.policy}</code>{x.note ? ` · ${x.note}` : ""}</> })) });
      skip = [];
    };
    for (const st of trace) {
      if (!st.matched) {
        skip.push(st);
        continue;
      }
      flush();
      if (st.effect === "deny") out.push({ state: "fail", title: t("pol.s.denyRule", { p: st.policy }), detail: st.note });
      else if (st.failed?.length) out.push({ state: d.needs_approval && st.policy === d.policy ? "warn" : "fail", title: t("pol.s.conditions", { p: st.policy }), list: st.failed.map((f) => ({ state: d.needs_approval && st.policy === d.policy ? "warn" : "fail", text: f })) });
      else out.push({ state: "ok", title: t("pol.s.allows", { p: st.policy, what: `${req.login}@${req.target}` }), detail: st.note });
    }
    flush();
    if (!trace.length) out.push({ state: "fail", title: t("pol.s.noRule") });
    return out;
  }, [d, req, user, t]);
  const kind = d.allowed ? (d.needs_mfa ? "wait" : "allow") : d.needs_approval || d.needs_mfa ? "wait" : "deny";
  const perms = d.permissions ? Object.entries(d.permissions).filter(([k, v]) => v === true && k !== "local_forward").map(([k]) => k) : [];
  return (
    <>
      <ExplainPath steps={steps} stagger={80} onDone={() => setDone(true)} />
      {done && (
        <DecisionBox kind={kind} title={kind === "allow" ? t("pol.d.allowed") : d.needs_approval ? t("pol.d.approval") : d.needs_mfa ? t("pol.d.mfa") : t("pol.d.denied")}>
          {kind === "allow"
            ? t("pol.d.allowedBody", {
                policy: d.policy ?? "",
                perms: perms.join(", ") || "—",
                rec: d.recording?.mode === "metadata" ? t("pol.d.recMeta") : t("pol.d.recFull"),
                max: d.max_session ? humanDuration(d.max_session / 1e9) : "—",
              }) + (d.require_confirm ? " " + t("pol.d.confirm") : "")
            : d.needs_approval
              ? t("pol.d.approvalBody", { who: [...(d.needs_approval.approvers.groups ?? []), ...(d.needs_approval.approvers.users ?? [])].join(", "), d: d.needs_approval.max_duration })
              : d.needs_mfa
                ? t("pol.d.mfaBody")
                : (d.reasons ?? []).join(" · ") || t("pol.d.deniedBody")}
        </DecisionBox>
      )}
    </>
  );
}

// ---------------- editor ----------------

const EMPTY: Policy = {
  id: "",
  name: "",
  description: "",
  priority: 100,
  effect: "allow",
  subjects: { groups: [], users: [], roles: [] },
  targets: { names: [], tags: {} },
  logins: [],
  permissions: { shell: true, exec: true, sftp: false, local_forward: [], remote_forward: false, agent_forward: false },
  conditions: {},
  recording: { mode: "full", capture_input: false, capture_exec_output: 1048576 },
  enabled: true,
  managed_by: "ui",
};

function Editor({ p, onClose }: { p: Policy | null; onClose: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const isNew = !p;
  const ro = p?.managed_by === "file";
  const [f, setF] = useState<Policy>(() => structuredClone(p ?? EMPTY));
  const [tags, setTags] = useState<string[]>(tagsToList(p?.targets.tags));
  const [del, setDel] = useState(false);
  const set = (fn: (x: Policy) => void) =>
    setF((old) => {
      const n = structuredClone(old);
      fn(n);
      return n;
    });
  const c = f.conditions;
  const save = useMutation({
    mutationFn: () => {
      const body: Policy = { ...f, targets: { ...f.targets, tags: listToTags(tags) } };
      return isNew ? api.post<Policy>(`${V1}/policies`, body) : api.put<Policy>(`${V1}/policies/${p!.id}`, body);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["policies"] });
      void qc.invalidateQueries({ queryKey: ["my-targets"] });
      toast(isNew ? t("pol.created") : t("pol.saved"));
      onClose();
    },
  });
  const remove = useMutation({
    mutationFn: () => api.del(`${V1}/policies/${p!.id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["policies"] });
      toast(t("pol.deleted"));
      onClose();
    },
  });
  const sec = (title: string, children: ReactNode) => (
    <fieldset className={s.editorSection} disabled={ro} style={{ border: 0, margin: 0, padding: 0 }}>
      <h3>{title}</h3>
      {children}
    </fieldset>
  );
  return (
    <Drawer
      wide
      title={isNew ? t("pol.new") : <span className="mono">{p!.name}</span>}
      label={isNew ? t("pol.new") : p!.name}
      icon={<Icon name="rules" className="muted" />}
      onClose={onClose}
      footer={
        ro ? (
          <Button onClick={onClose}>{t("common.close")}</Button>
        ) : (
          <>
            {!isNew && <Button variant="ghost" icon="trash" onClick={() => setDel(true)}>{t("common.delete")}</Button>}
            <span className="grow" />
            <Button onClick={onClose}>{t("common.cancel")}</Button>
            <Button variant="primary" busy={save.isPending} disabled={!f.name} onClick={() => save.mutate()}>{isNew ? t("common.create") : t("common.save")}</Button>
          </>
        )
      }
    >
      {ro && <Notice icon="file">{t("pol.fileManaged")}</Notice>}
      {save.isError && <Notice tone="err" title={t("pol.invalid")}>{isApiError(save.error) ? save.error.message : t("common.error")}</Notice>}
      {sec(
        t("pol.e.basics"),
        <>
          <div className={s.grid2}>
            <LabeledInput label={t("common.name")} mono value={f.name} onChange={(e) => set((x) => (x.name = e.target.value))} placeholder="prod-db-oncall" data-autofocus />
            <LabeledInput label={t("pol.e.priority")} type="number" value={f.priority} onChange={(e) => set((x) => (x.priority = Number(e.target.value)))} hint={t("pol.e.priorityHint")} />
          </div>
          <LabeledInput label={t("common.description")} value={f.description ?? ""} onChange={(e) => set((x) => (x.description = e.target.value))} />
          <div className="row">
            <Segmented label={t("pol.e.effect")} value={f.effect} onChange={(v) => set((x) => (x.effect = v))} options={[{ value: "allow", label: t("pol.e.allow") }, { value: "deny", label: t("pol.e.deny") }]} />
            <Switch checked={f.enabled} onChange={(v) => set((x) => (x.enabled = v))} label={t("cfgTargets.enabled")} />
          </div>
        </>,
      )}
      {sec(
        t("pol.e.who"),
        <>
          <Field label={t("users.groups")}><ListInput value={f.subjects.groups ?? []} onChange={(v) => set((x) => (x.subjects.groups = v))} placeholder="sre oncall" label={t("users.groups")} /></Field>
          <div className={s.grid2}>
            <Field label={t("nav.users")}><ListInput value={f.subjects.users ?? []} onChange={(v) => set((x) => (x.subjects.users = v))} placeholder="alice" label={t("nav.users")} /></Field>
            <Field label={t("users.roles")}><ListInput value={f.subjects.roles ?? []} onChange={(v) => set((x) => (x.subjects.roles = v))} placeholder="user" label={t("users.roles")} /></Field>
          </div>
        </>,
      )}
      {sec(
        t("pol.e.where"),
        <>
          <Field label={t("pol.e.tags")} hint={t("pol.e.tagsHint")}><ListInput value={tags} onChange={setTags} placeholder="env:prod role:db pci:*" label={t("pol.e.tags")} /></Field>
          <Field label={t("pol.e.names")} hint={t("pol.e.namesHint")}><ListInput value={f.targets.names ?? []} onChange={(v) => set((x) => (x.targets.names = v))} placeholder="db01 *" label={t("pol.e.names")} /></Field>
          <Field label={t("targets.logins")} hint={t("pol.e.loginsHint")}><ListInput value={f.logins ?? []} onChange={(v) => set((x) => (x.logins = v))} placeholder="root postgres $user" label={t("targets.logins")} /></Field>
        </>,
      )}
      {sec(
        t("pol.e.what"),
        <>
          <div className={s.grid3}>
            {(["shell", "exec", "sftp", "remote_forward", "agent_forward"] as const).map((k) => (
              <Switch key={k} checked={!!f.permissions[k]} onChange={(v) => set((x) => (x.permissions[k] = v))} label={t(`pol.perm.${k}`)} />
            ))}
          </div>
          <Field label={t("pol.perm.local_forward")} hint={t("pol.e.fwdHint")}><ListInput value={f.permissions.local_forward ?? []} onChange={(v) => set((x) => (x.permissions.local_forward = v))} placeholder="127.0.0.1:5432 *:8443" label={t("pol.perm.local_forward")} /></Field>
        </>,
      )}
      {sec(
        t("pol.e.conditions"),
        <>
          <div className={s.grid2}>
            <Field label={t("pol.e.acr")} htmlFor="pe-acr" hint={t("pol.e.acrHint")}>
              <Select id="pe-acr" value={c.require_acr ?? ""} onChange={(e) => set((x) => (x.conditions.require_acr = e.target.value || undefined))}>
                <option value="">{t("common.none")}</option>
                <option value="mfa">mfa</option>
                <option value="hwk">hwk</option>
              </Select>
            </Field>
            <Field label={t("pol.e.cidrs")}><ListInput value={c.source_cidrs ?? []} onChange={(v) => set((x) => (x.conditions.source_cidrs = v.length ? v : undefined))} placeholder="198.51.100.0/24" label={t("pol.e.cidrs")} /></Field>
          </div>
          <div className={s.grid2}>
            <LabeledInput label={t("pol.e.tz")} mono value={c.time?.tz ?? ""} onChange={(e) => set((x) => (x.conditions.time = { tz: e.target.value, windows: x.conditions.time?.windows ?? [] }))} placeholder="Europe/Berlin" />
            <Field label={t("pol.e.windows")} hint={t("pol.e.windowsHint")}><ListInput mono value={c.time?.windows ?? []} onChange={(v) => set((x) => (x.conditions.time = v.length ? { tz: x.conditions.time?.tz || "UTC", windows: v } : undefined))} placeholder="Mon-Fri 07:00-20:00" label={t("pol.e.windows")} /></Field>
          </div>
          <div className={s.grid2}>
            <LabeledInput label={t("pol.e.maxSession")} mono value={c.max_session ?? ""} onChange={(e) => set((x) => (x.conditions.max_session = e.target.value || undefined))} placeholder="4h" />
            <LabeledInput label={t("pol.e.idle")} mono value={c.idle_timeout ?? ""} onChange={(e) => set((x) => (x.conditions.idle_timeout = e.target.value || undefined))} placeholder="30m" />
          </div>
          <Switch checked={!!c.require_confirm} onChange={(v) => set((x) => (x.conditions.require_confirm = v || undefined))} label={t("pol.e.confirm")} description={t("pol.e.confirmHint")} />
          <Switch checked={!!c.require_audit_delivery} onChange={(v) => set((x) => (x.conditions.require_audit_delivery = v || undefined))} label={t("pol.e.delivery")} description={t("pol.e.deliveryHint")} />
          <Switch checked={!!c.disallow_browser_login} onChange={(v) => set((x) => (x.conditions.disallow_browser_login = v || undefined))} label={t("pol.e.noBrowser")} description={t("pol.e.noBrowserHint")} />
          <Switch
            checked={!!c.require_approval}
            onChange={(v) => set((x) => (x.conditions.require_approval = v ? { approvers: { groups: [] }, max_duration: "2h", count: 1 } : undefined))}
            label={t("pol.e.approval")}
            description={t("pol.e.approvalHint")}
          />
          {c.require_approval && (
            <div className={s.grid3}>
              <Field label={t("pol.e.approvers")}><ListInput value={c.require_approval.approvers.groups ?? []} onChange={(v) => set((x) => (x.conditions.require_approval!.approvers.groups = v))} placeholder="db-owners" label={t("pol.e.approvers")} /></Field>
              <LabeledInput label={t("pol.e.maxDuration")} mono value={c.require_approval.max_duration} onChange={(e) => set((x) => (x.conditions.require_approval!.max_duration = e.target.value))} placeholder="2h" />
              <LabeledInput label={t("pol.e.count")} type="number" min={1} max={5} value={c.require_approval.count ?? 1} onChange={(e) => set((x) => (x.conditions.require_approval!.count = Number(e.target.value)))} />
            </div>
          )}
        </>,
      )}
      {sec(
        t("pol.e.recording"),
        <>
          <Segmented label={t("pol.e.recording")} value={f.recording.mode === "metadata" ? "metadata" : "full"} onChange={(v) => set((x) => (x.recording.mode = v))} options={[{ value: "full", label: t("pol.e.recFull") }, { value: "metadata", label: t("pol.e.recMeta") }]} />
          <Switch checked={f.recording.capture_input} onChange={(v) => set((x) => (x.recording.capture_input = v))} label={t("pol.e.captureInput")} description={t("pol.e.captureInputHint")} />
          <LabeledInput label={t("pol.e.execOutput")} type="number" min={0} value={f.recording.capture_exec_output} onChange={(e) => set((x) => (x.recording.capture_exec_output = Number(e.target.value)))} hint={bytes(f.recording.capture_exec_output)} />
        </>,
      )}
      {del && (
        <Dialog
          title={t("pol.deleteTitle", { name: p!.name })}
          onClose={() => setDel(false)}
          footer={
            <>
              <Button onClick={() => setDel(false)}>{t("common.cancel")}</Button>
              <Button variant="danger-solid" busy={remove.isPending} onClick={() => remove.mutate()}>{t("common.delete")}</Button>
            </>
          }
        >
          <p>{t("pol.deleteBody")}</p>
        </Dialog>
      )}
    </Drawer>
  );
}
