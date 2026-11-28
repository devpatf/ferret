import { useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./targets.module.css";
import { usePageTitle } from "../../app/title";
import { api, saveResponse, isApiError } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { MyTarget, SystemInfo } from "../../api/types";
import { useT } from "../../i18n";
import { Badge, Button, Card, CommandChip, Dialog, Drawer, Empty, Field, Icon, Input, Kv, Notice, PageHeader, Segmented, Select, SkeletonRows, Tags, Textarea, cx, toast } from "../../ui";
import { hms, relative, when } from "../../lib/fmt";

type Style = "jump" | "direct";
const STYLE_KEY = "ferret-cmd-style";

function loadStyle(): Style {
  try {
    return localStorage.getItem(STYLE_KEY) === "direct" ? "direct" : "jump";
  } catch {
    return "jump";
  }
}

/** Server commands carry the default login; swap it for the selected one. */
export function commandFor(mt: MyTarget, style: Style, login: string, sys?: SystemInfo): string {
  const base = style === "jump" ? mt.jump_command : mt.ssh_command;
  const def = mt.logins[0];
  if (base && def && base.includes(`${def}@${mt.target.name}`)) return base.replace(`${def}@${mt.target.name}`, `${login}@${mt.target.name}`);
  if (base && !def) return base;
  const host = sys?.ssh_host ?? location.hostname;
  return style === "jump" ? `ssh -J ${host} ${login}@${mt.target.name}` : `ssh -l ${login}@${mt.target.name} ${host}`;
}

export default function MyTargets() {
  const t = useT();
  usePageTitle(t("nav.targets"));
  const [params, setParams] = useSearchParams();
  const filter = params.get("q") ?? "";
  const targets = useQuery(q.myTargets());
  const system = useQuery(q.system());
  const [style, setStyleState] = useState<Style>(loadStyle);
  const [logins, setLogins] = useState<Record<string, string>>({});
  const [info, setInfo] = useState<MyTarget | null>(null);
  const [req, setReq] = useState<MyTarget | null>(null);
  const nav = useNavigate();

  const setStyle = (v: Style) => {
    setStyleState(v);
    try {
      localStorage.setItem(STYLE_KEY, v);
    } catch {
      /* ignore */
    }
  };

  const list = useMemo(() => {
    const f = filter.trim().toLowerCase();
    const all = targets.data ?? [];
    if (!f) return all;
    return all.filter((mt) => {
      const tags = Object.entries(mt.target.tags ?? {}).map(([k, v]) => (v ? `${k}:${v}` : k).toLowerCase());
      return mt.target.name.toLowerCase().includes(f) || tags.some((x) => x.includes(f)) || (mt.target.description ?? "").toLowerCase().includes(f);
    });
  }, [targets.data, filter]);

  const host = system.data?.ssh_host ?? "ferret";
  const loginOf = (mt: MyTarget) => logins[mt.target.id] ?? mt.logins[0] ?? "root";

  const downloadConfig = async () => {
    try {
      await saveResponse(await api.get<Response>(`${V1}/me/ssh-config`, undefined, { raw: true }), "ferret_ssh_config");
    } catch {
      toast(t("common.error"), { icon: "x", tone: "err" });
    }
  };

  return (
    <>
      <PageHeader
        title={t("nav.targets")}
        description={<>{t("targets.lead", { host })}</>}
        actions={
          <>
            <Segmented label={t("targets.cmdStyle")} value={style} onChange={setStyle} options={[{ value: "jump", label: "ProxyJump" }, { value: "direct", label: t("targets.direct") }]} />
            <Button icon="download" onClick={downloadConfig}>
              ssh_config
            </Button>
          </>
        }
      />
      <div className={s.toolbar}>
        <Input
          value={filter}
          onChange={(e) => setParams(e.target.value ? { q: e.target.value } : {}, { replace: true })}
          placeholder={t("targets.filterPh")}
          aria-label={t("targets.filter")}
          type="search"
        />
        {targets.data && (
          <span className="subtle small">
            {t("targets.count", { n: list.length, total: targets.data.length })}
          </span>
        )}
      </div>
      {targets.isPending ? (
        <SkeletonRows rows={5} h={64} />
      ) : targets.isError ? (
        <Card>
          <Empty title={t("common.errorLoad")} icon="broken" action={<Button onClick={() => targets.refetch()}>{t("common.retry")}</Button>}>
            {targets.error.message}
          </Empty>
        </Card>
      ) : targets.data.length === 0 ? (
        <Card>
          <Empty title={t("targets.emptyTitle")} command="ferret login">
            {t("targets.emptyBody")}
          </Empty>
        </Card>
      ) : list.length === 0 ? (
        <Card>
          <Empty title={t("targets.noMatch", { q: filter })} icon="search">
            {t("targets.noMatchBody")}
          </Empty>
        </Card>
      ) : (
        <div className={s.list}>
          {list.map((mt, i) => {
            const login = loginOf(mt);
            const cmd = commandFor(mt, style, login, system.data);
            const locked = mt.access === "approval" && !mt.grant_until;
            return (
              <Card key={mt.target.id} className={cx(s.tg, locked && s.locked)} style={{ animationDelay: `${Math.min(i, 12) * 25}ms` }}>
                <div className={s.nm}>
                  <span className={s.sv}>
                    <Icon name="server" />
                  </span>
                  <div style={{ minWidth: 0 }}>
                    <b>{mt.target.name}</b>
                    <small>
                      {mt.target.description ? `${mt.target.description} · ` : ""}
                      {t("targets.via", { policy: mt.policy })}
                    </small>
                  </div>
                </div>
                <div className={s.tags}>
                  <Tags tags={mt.target.tags}>
                    {mt.grant_until ? (
                      <Badge tone="ok" icon="clock" title={when(mt.grant_until)}>
                        {t("targets.grantUntil", { time: hms(mt.grant_until).slice(0, 5) })}
                      </Badge>
                    ) : mt.access === "approval" ? (
                      <Badge tone="warn">{t("access.approval")}</Badge>
                    ) : mt.access === "mfa" ? (
                      <Badge tone="warn" icon="passkey">{t("access.mfa")}</Badge>
                    ) : null}
                  </Tags>
                </div>
                <div className={s.lselWrap}>
                  {mt.logins.length > 1 ? (
                    <Select className={s.lsel} aria-label={t("targets.loginFor", { name: mt.target.name })} value={login} onChange={(e) => setLogins((x) => ({ ...x, [mt.target.id]: e.target.value }))}>
                      {mt.logins.map((l) => (
                        <option key={l}>{l}</option>
                      ))}
                    </Select>
                  ) : (
                    <code className="muted">{login}</code>
                  )}
                </div>
                <CommandChip className={s.cmd} command={cmd} />
                <div className={s.acts}>
                  <Button size="sm" variant="ghost" iconOnly icon="key" aria-label={t("targets.details", { name: mt.target.name })} onClick={() => setInfo(mt)} />
                  {locked ? (
                    <Button size="sm" onClick={() => setReq(mt)}>
                      {t("targets.request")}
                    </Button>
                  ) : (
                    <Button size="sm" icon="term" aria-label={t("targets.connect")} onClick={() => nav(`/terminal?target=${encodeURIComponent(mt.target.name)}&login=${encodeURIComponent(login)}`)}>
                      <span className={s.hideSm}>{t("targets.connect")}</span>
                    </Button>
                  )}
                </div>
              </Card>
            );
          })}
        </div>
      )}
      {info && (
        <TargetInfo
          mt={info}
          style={style}
          login={loginOf(info)}
          onClose={() => setInfo(null)}
          onConnect={() => nav(`/terminal?target=${encodeURIComponent(info.target.name)}&login=${encodeURIComponent(loginOf(info))}`)}
          onRequest={() => {
            setReq(info);
            setInfo(null);
          }}
        />
      )}
      {req && <RequestDialog mt={req} initialLogin={loginOf(req)} onClose={() => setReq(null)} />}
    </>
  );
}

function TargetInfo({ mt, style, login, onClose, onConnect, onRequest }: { mt: MyTarget; style: Style; login: string; onClose: () => void; onConnect: () => void; onRequest: () => void }) {
  const t = useT();
  const system = useQuery(q.system());
  const locked = mt.access === "approval" && !mt.grant_until;
  return (
    <Drawer
      title={<span className="mono">{mt.target.name}</span>}
      label={mt.target.name}
      icon={<Icon name="server" className="muted" />}
      onClose={onClose}
      footer={
        locked ? (
          <Button variant="primary" onClick={onRequest}>{t("targets.request")}</Button>
        ) : (
          <Button variant="primary" icon="term" onClick={onConnect}>{t("targets.connect")}</Button>
        )
      }
    >
      {mt.target.description && <p className="muted">{mt.target.description}</p>}
      <Kv
        items={[
          [t("targets.tags"), <Tags key="t" tags={mt.target.tags} />],
          [t("targets.logins"), mt.logins.map((l) => <code key={l} style={{ marginRight: 6 }}>{l}</code>)],
          [t("targets.policy"), <code key="p">{mt.policy}</code>],
          [t("targets.access"), <Badge key="a" tone={mt.access === "allowed" ? "ok" : "warn"}>{t(`access.${mt.access}`)}</Badge>],
          ...(mt.grant_until ? [[t("targets.grant"), `${when(mt.grant_until)} UTC · ${relative(mt.grant_until)}`] as [string, string]] : []),
        ]}
      />
      <div className={s.drawerSection}>
        <div className="label">ProxyJump</div>
        <CommandChip command={commandFor(mt, "jump", login, system.data)} />
        <div className="label">{t("targets.direct")}</div>
        <CommandChip command={commandFor(mt, "direct", login, system.data)} />
        <p className="small muted">{style === "jump" ? t("targets.jumpExplain") : t("targets.directExplain")}</p>
      </div>
      <Notice icon="shield">{t("targets.certNote")}</Notice>
    </Drawer>
  );
}

const DURATIONS = ["30m", "1h", "2h", "4h", "8h"];

function RequestDialog({ mt, initialLogin, onClose }: { mt: MyTarget; initialLogin: string; onClose: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const [login, setLogin] = useState(initialLogin);
  const [duration, setDuration] = useState("2h");
  const [reason, setReason] = useState("");
  const m = useMutation({
    mutationFn: () => api.post(`${V1}/my/requests`, { target: mt.target.name, login, duration, reason }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["my-requests"] });
      toast(t("targets.requested"), { icon: "inbox" });
      onClose();
    },
  });
  return (
    <Dialog
      title={t("targets.requestTitle", { what: `${login}@${mt.target.name}` })}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("common.cancel")}</Button>
          <Button variant="primary" busy={m.isPending} disabled={reason.trim().length < 3} onClick={() => m.mutate()}>
            {t("targets.send")}
          </Button>
        </>
      }
    >
      <p>{t("targets.requestBody", { policy: mt.policy })}</p>
      {m.isError && <Notice tone="err">{isApiError(m.error) ? m.error.message : t("common.error")}</Notice>}
      <div className="row" style={{ alignItems: "flex-start" }}>
        <Field label={t("targets.login")} htmlFor="rq-login">
          <Select id="rq-login" mono value={login} onChange={(e) => setLogin(e.target.value)}>
            {mt.logins.map((l) => (
              <option key={l}>{l}</option>
            ))}
          </Select>
        </Field>
        <Field label={t("targets.duration")} htmlFor="rq-dur">
          <Select id="rq-dur" value={duration} onChange={(e) => setDuration(e.target.value)}>
            {DURATIONS.map((d) => (
              <option key={d} value={d}>
                {d}
              </option>
            ))}
          </Select>
        </Field>
      </div>
      <Field label={t("targets.reason")} hint={t("targets.reasonHint")} htmlFor="rq-reason">
        <Textarea id="rq-reason" value={reason} onChange={(e) => setReason(e.target.value)} placeholder={t("targets.reasonPh")} required data-autofocus />
      </Field>
    </Dialog>
  );
}
