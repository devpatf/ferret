import { useEffect, useMemo, useState } from "react";
import { useParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import s from "./confirm.module.css";
import btn from "../../ui/controls.module.css";
import { StandalonePage, hostOf } from "../../app/Standalone";
import { useSession } from "../../app/session";
import { api, isApiError } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { FlowOptions, LoginApprovalView } from "../../api/types";
import { useT, type TFunc } from "../../i18n";
import { Avatar, Button, Card, Checkbox, DecisionBox, ExplainPath, FingerprintChip, Icon, Kv, Notice, Skeleton, Tag, cx, type Step } from "../../ui";
import { clock, hms } from "../../lib/fmt";
import { useDocumentTitle, useNow } from "../../lib/hooks";
import { getAssertion, webauthnSupported } from "../../lib/webauthn";

type Phase = "idle" | "passkey" | "sending" | "approved" | "denied" | "error" | "sso";

export default function Confirm() {
  const t = useT();
  useDocumentTitle(t("confirm.title"));
  const { code = "" } = useParams();
  const { me, sso } = useSession();
  const system = useQuery(q.system());
  const ap = useQuery(q.approval(code));
  const now = useNow();
  const [phase, setPhase] = useState<Phase>("idle");
  const [err, setErr] = useState("");
  // the browser is not on the SSH client's address: the user has to confirm that address explicitly
  const [ack, setAck] = useState(false);
  const [firstSeen, setFirstSeen] = useState(0);
  useEffect(() => {
    if (ap.data && !firstSeen) setFirstSeen(Date.now());
  }, [ap.data, firstSeen]);

  const host = hostOf(system.data?.public_url);
  const a = ap.data;
  const expiresAt = a ? new Date(a.expires_at).getTime() : 0;
  const left = Math.max(0, (expiresAt - now) / 1000);
  const total = a ? Math.max(60, (expiresAt - (firstSeen || now)) / 1000) : 1;
  // an approval decided elsewhere (other tab, CLI timeout) shows its final state
  const decided: Phase | null = a?.status === "approved" ? "approved" : a?.status === "denied" ? "denied" : null;
  const shown: Phase = phase === "idle" && decided ? decided : phase;
  const expired = !!a && (left <= 0 || a.status === "expired" || a.status === "canceled") && shown !== "approved" && shown !== "denied";
  const needAck = !!a && a.purpose === "login" && !a.same_ip;
  const provider = me.user.source.startsWith("oidc:") ? me.user.source.slice(5) : system.data?.providers[0]?.id;

  const approve = async () => {
    setErr("");
    try {
      const body: Record<string, unknown> = {};
      if (needAck) body.acknowledge_source_ip = a!.source_ip;
      if (webauthnSupported() && me.mfa.passkeys > 0) {
        setPhase("passkey");
        const begin = await api.post<FlowOptions>(`${V1}/auth/webauthn/begin`, {}, { reauth: false });
        const credential = await getAssertion(begin);
        body.webauthn = { flow_id: begin.flow_id, credential };
      }
      setPhase("sending");
      // Without a fresh proof (passkey, or a sign-in with a second factor ≤ 5 min) the server answers
      // reauth_required: local accounts get the re-auth dialog and the request is retried once, SSO
      // accounts sign in again at the IdP and come back here.
      await api.post(`${V1}/approvals/${encodeURIComponent(code)}/approve`, body, { reauth: !sso, authRedirect: false });
      setPhase("approved");
    } catch (e) {
      if (isApiError(e, "reauth_required")) {
        if (sso) {
          setPhase("sso");
          return;
        }
        setPhase("error");
        setErr(me.mfa.totp || me.mfa.passkeys > 0 ? t("confirm.needFresh") : t("confirm.needFactor"));
        return;
      }
      setPhase("error");
      setErr(e instanceof DOMException && e.name === "NotAllowedError" ? t("login.passkeyCancelled") : isApiError(e) ? e.message : t("common.error"));
    }
  };

  const deny = async () => {
    setErr("");
    setPhase("sending");
    try {
      await api.post(`${V1}/approvals/${encodeURIComponent(code)}/deny`, {}, { reauth: false });
      setPhase("denied");
    } catch (e) {
      setPhase("error");
      setErr(isApiError(e) ? e.message : t("common.error"));
    }
  };

  const steps = useMemo<Step[]>(
    () =>
      a
        ? [
            { state: "ok", title: me.mfa.passkeys > 0 && webauthnSupported() ? t("confirm.stepPasskey") : t("confirm.stepIdentity"), detail: `${me.user.name} · ${t("confirm.userVerification")}` },
            { state: "ok", title: t("confirm.stepApproved", { what: `${a.login}@${a.target}` }), detail: t("confirm.stepPolicyNone") },
            { state: "ok", title: t("confirm.stepBack"), detail: t("confirm.stepBackSub") },
          ]
        : [],
    [a, me, t],
  );

  return (
    <StandalonePage
      host={host}
      brandTo="/targets"
      right={
        <span className={s.user}>
          <Avatar name={me.user.name} />
          <span className={s.uname}>{me.user.name}</span>
        </span>
      }
    >
      <div className={s.grid}>
        <Card className={s.card}>
          {ap.isPending ? (
            <div className="stack">
              <Skeleton w={140} h={12} />
              <Skeleton w="80%" h={28} />
              <Skeleton h={120} r={10} />
              <Skeleton h={120} r={10} />
            </div>
          ) : ap.isError ? (
            <>
              <div className="label">{t("confirm.kicker")}</div>
              <h1>{isApiError(ap.error, "not_found") ? t("confirm.unknownTitle") : isApiError(ap.error, "forbidden") ? t("confirm.foreignTitle") : t("common.error")}</h1>
              <p className={s.lead}>{isApiError(ap.error, "not_found") ? t("confirm.unknownBody") : isApiError(ap.error, "forbidden") ? t("confirm.foreignBody") : ap.error.message}</p>
            </>
          ) : (
            <ApprovalBody
              a={a!}
              t={t}
              left={left}
              total={total}
              expired={expired}
              phase={shown}
              err={err}
              steps={steps}
              onApprove={approve}
              onDeny={deny}
              needAck={needAck}
              passkey={webauthnSupported() && me.mfa.passkeys > 0}
              ack={ack}
              onAck={setAck}
              ssoHref={provider ? `/auth/oidc/${encodeURIComponent(provider)}/start?reauth=1&return_to=${encodeURIComponent(`/a/${code}`)}` : undefined}
              sso={sso}
              host={host}
            />
          )}
        </Card>
        <div className={s.termWrap}>
          <div className="label">{t("confirm.terminalShows")}</div>
          <div className={s.termMock} aria-hidden="true">
            <div className={s.termBar}>
              <i />
              <i />
              <i />
              <span>{me.user.name}@laptop — zsh</span>
            </div>
            <TermMock a={a} host={host} sshHost={system.data?.ssh_host || host} publicUrl={(system.data?.public_url || `https://${host}`).replace(/\/$/, "")} phase={shown} expired={expired} user={me.user.name} code={code} t={t} />
          </div>
        </div>
      </div>
    </StandalonePage>
  );
}

function Tiles({ code }: { code: string }) {
  const chars = [...code.toUpperCase()];
  let k = 0;
  return (
    <div className={s.tiles} aria-label={code} role="img">
      {chars.map((c, i) =>
        c === "-" ? (
          <i key={i} />
        ) : (
          <b key={i} style={{ animationDelay: `${k++ * 40}ms` }}>
            {c}
          </b>
        ),
      )}
    </div>
  );
}

function ApprovalBody(p: {
  a: LoginApprovalView;
  t: TFunc;
  left: number;
  total: number;
  expired: boolean;
  phase: Phase;
  err: string;
  steps: Step[];
  onApprove: () => void;
  onDeny: () => void;
  needAck: boolean;
  passkey: boolean;
  ack: boolean;
  onAck: (v: boolean) => void;
  ssoHref?: string;
  sso: boolean;
  host: string;
}) {
  const { a, t, left, expired, phase } = p;
  const what = `${a.login}@${a.target}`;
  const route = a.via === "jump" ? "ProxyJump" : a.via === "web" ? t("confirm.viaWeb") : t("confirm.viaDirect");
  const busy = phase === "passkey" || phase === "sending";
  return (
    <>
      <div className="label">{a.purpose === "confirm" ? t("confirm.kickerStepUp") : t("confirm.kicker")}</div>
      <h1>
        {t("confirm.heading")} <code>{what}</code>?
      </h1>
      <p className={s.lead}>{t(a.purpose === "confirm" ? "confirm.leadConfirm" : "confirm.leadLogin", { user: a.user?.name ?? "", host: p.host })}</p>
      <div className={cx(s.codebox, left < 30 && s.low)}>
        <div className="label">{t("confirm.checkCode")}</div>
        <Tiles code={a.code} />
        {phase !== "approved" && phase !== "denied" && (
          <div className={s.expires}>
            <Icon name="clock" />
            <span>{expired ? t("confirm.expired") : <>{t("confirm.expiresIn")} <b className="num">{clock(left)}</b></>}</span>
            <span className={s.bar}>
              <i style={{ transform: `scaleX(${Math.min(1, left / p.total || 0)})` }} />
            </span>
          </div>
        )}
      </div>
      <Kv
        className={s.kv}
        items={[
          [t("confirm.from"), <code key="ip">{a.source_ip}</code>],
          [t("confirm.client"), <code key="c">{a.client_version || "—"}</code>],
          ...(a.key_fp ? [[t("confirm.key"), <FingerprintChip key="k" fp={a.key_fp} />] as [string, React.ReactNode]] : []),
          [
            t("confirm.route"),
            <span key="r">
              <Tag>{route}</Tag> → <code>{a.target}</code>
            </span>,
          ],
        ]}
      />
      {p.needAck && phase !== "approved" && phase !== "denied" && !expired && (
        <div className={s.ack}>
          <div className={s.ackHead}>
            <Icon name="globe" />
            <b>{t("confirm.otherIpTitle")}</b>
          </div>
          <p>{t("confirm.otherIpBody")}</p>
          <code className={s.ackIp}>{a.source_ip}</code>
          <Checkbox checked={p.ack} onChange={p.onAck}>
            {t("confirm.ackIp", { ip: a.source_ip })}
          </Checkbox>
        </div>
      )}
      {phase === "approved" ? (
        <ExplainPath steps={p.steps} stagger={260} />
      ) : phase === "denied" ? (
        <DecisionBox kind="deny" title={t("confirm.deniedTitle")}>
          {t("confirm.deniedBody", { ip: a.source_ip })}
        </DecisionBox>
      ) : expired ? (
        <Notice tone="warn" icon="clock" title={t("confirm.expiredTitle")}>
          {t("confirm.expiredBody")}
        </Notice>
      ) : (
        <>
          {p.err && (
            <div style={{ marginBottom: 14 }}>
              <Notice tone="err" icon="x">{p.err}</Notice>
            </div>
          )}
          {phase === "sso" && (
            <div style={{ marginBottom: 14 }}>
              <Notice tone="warn" icon="sso" title={t("confirm.freshTitle")}>
                {t("confirm.freshBody")}
              </Notice>
            </div>
          )}
          <div className={s.acts}>
            {phase === "sso" && p.ssoHref ? (
              <a className={cx(btn.btn, btn.lg, btn.primary)} href={p.ssoHref}>
                <Icon name="sso" />
                {t("confirm.ssoAgain")}
              </a>
            ) : (
              <Button variant="primary" size="lg" icon={p.passkey ? "passkey" : "check"} onClick={p.onApprove} busy={busy} disabled={p.needAck && !p.ack} data-autofocus>
                {phase === "passkey" ? t("confirm.touchKey") : p.passkey ? t("confirm.approve") : t("confirm.approvePlain")}
              </Button>
            )}
            <Button variant="danger" size="lg" onClick={p.onDeny} disabled={busy}>
              {t("confirm.deny")}
            </Button>
          </div>
          <p className={s.fine}>{t("confirm.fine")}</p>
        </>
      )}
    </>
  );
}

function TermMock({ a, host, sshHost, publicUrl, phase, expired, user, code, t }: { a?: LoginApprovalView; host: string; sshHost: string; publicUrl: string; phase: Phase; expired: boolean; user: string; code: string; t: TFunc }) {
  const url = `${publicUrl}/a/${code}`;
  // ssh_host may carry a port ("ferret.example.com:2222")
  const [h, port] = sshHost.includes(":") && !sshHost.includes("]") ? sshHost.split(":") : [sshHost, ""];
  const cmd = a ? (a.via === "jump" ? `ssh -J ${sshHost} ${a.login}@${a.target}` : `ssh${port ? ` -p ${port}` : ""} -l ${a.login}@${a.target} ${h}`) : "ssh …";
  return (
    <pre className={s.term}>
      <span className={s.p}>{user}@laptop </span>
      {`~ % ${cmd}\n`}
      <span className={s.a}>Ferret</span>
      <span className={s.d}>{` · ${host}\n`}</span>
      {t("confirm.termConfirm") + "\n\n  "}
      <span className={s.a}>{url}</span>
      {"\n\n  Code  "}
      <span className={s.y}>{a?.code ?? code}</span>
      {a && <span className={s.d}>{`   (${t("confirm.termExpires", { time: hms(a.expires_at) })})`}</span>}
      {"\n\n"}
      {phase === "approved" ? (
        <span className={s.new}>
          <span className={s.g}>{t("confirm.termConfirmed", { user }) + "\n"}</span>
          <span className={s.d}>{t("confirm.termRecorded") + "\n\n"}</span>
          <span className={s.p}>{a ? `${a.login}@${a.target}` : ""}</span>
          {a?.login === "root" ? ":~# " : ":~$ "}
        </span>
      ) : phase === "denied" ? (
        <span className={s.new}>
          <span className={s.y}>{t("confirm.termDenied") + "\n"}</span>
          {`${a?.login}@${a?.target}: Permission denied (ferret).\n`}
          <span className={s.p}>{user}@laptop </span>
          {"~ % "}
        </span>
      ) : expired ? (
        <span className={s.new}>
          <span className={s.r}>{t("confirm.termExpired") + "\n"}</span>
          <span className={s.p}>{user}@laptop </span>
          {"~ % "}
        </span>
      ) : (
        <span className={s.d}>{t("confirm.termWaiting")}</span>
      )}
      <span className={s.cur} />
    </pre>
  );
}

