import { useState } from "react";
import { useNavigate, useSearchParams, Link } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./login.module.css";
import btn from "../../ui/controls.module.css";
import { StandalonePage, hostOf, safeReturn } from "../../app/Standalone";
import { api, isApiError, setCsrfToken } from "../../api/client";
import { keys, q, V1 } from "../../api/queries";
import type { FlowOptions, Me, MfaRequired } from "../../api/types";
import { useT } from "../../i18n";
import { Button, Icon, LabeledInput, Links, Logo, Notice, Skeleton, cx, toast } from "../../ui";
import { getAssertion, webauthnSupported } from "../../lib/webauthn";
import { reducedMotion } from "../../lib/hooks";
import { useDocumentTitle } from "../../lib/hooks";

type Busy = "" | `sso:${string}` | "passkey" | "local" | "mfa" | "mfa-pk";

export default function Login() {
  const t = useT();
  useDocumentTitle(t("login.title"));
  const [params] = useSearchParams();
  const nav = useNavigate();
  const qc = useQueryClient();
  const system = useQuery(q.system());
  const ret = safeReturn(params.get("return_to"));
  const [busy, setBusy] = useState<Busy>("");
  const [out, setOut] = useState(false);
  const [err, setErr] = useState(params.get("error") ?? "");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [mfa, setMfa] = useState<MfaRequired | null>(null);
  const [code, setCode] = useState("");

  const done = (me: Me) => {
    setCsrfToken(me.csrf_token);
    qc.setQueryData(keys.me, me);
    setOut(true);
    window.setTimeout(() => nav(ret, { replace: true }), reducedMotion() ? 30 : 420);
  };

  const fail = (e: unknown) => {
    if (isApiError(e, "rate_limited")) setErr(t("login.rateLimited"));
    else if (isApiError(e, "unauthorized")) setErr(t("login.wrong"));
    else if (isApiError(e)) setErr(e.message);
    else if (e instanceof DOMException && e.name === "NotAllowedError") setErr(t("login.passkeyCancelled"));
    else setErr(t("common.error"));
  };

  const passkey = async () => {
    setBusy("passkey");
    setErr("");
    try {
      const begin = await api.post<FlowOptions>(`${V1}/auth/passkey/begin`, {});
      const credential = await getAssertion(begin);
      done(await api.post<Me>(`${V1}/auth/passkey/finish`, { flow_id: begin.flow_id, credential }, { authRedirect: false }));
    } catch (e) {
      fail(e);
      setBusy("");
    }
  };

  const local = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy("local");
    setErr("");
    if ((system.data?.providers.length ?? 0) > 0) toast(t("login.breakglassToast"), { icon: "shield", ms: 4000 });
    try {
      const r = await api.post<Me | MfaRequired>(`${V1}/auth/login`, { username, password }, { authRedirect: false });
      if ("mfa_required" in r && r.mfa_required) {
        setMfa(r);
        setBusy("");
      } else done(r as Me);
    } catch (x) {
      fail(x);
      setBusy("");
    }
  };

  const submitTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mfa) return;
    setBusy("mfa");
    setErr("");
    try {
      done(await api.post<Me>(`${V1}/auth/mfa`, { mfa_token: mfa.mfa_token, totp: code }, { authRedirect: false }));
    } catch (x) {
      fail(x);
      setBusy("");
    }
  };

  const mfaPasskey = async () => {
    if (!mfa?.webauthn) return;
    setBusy("mfa-pk");
    setErr("");
    try {
      // the login answer already carries the request options for the user's security keys
      const credential = await getAssertion(mfa.webauthn);
      done(await api.post<Me>(`${V1}/auth/mfa`, { mfa_token: mfa.mfa_token, webauthn: { flow_id: mfa.webauthn.flow_id, credential } }, { authRedirect: false }));
    } catch (x) {
      fail(x);
      setBusy("");
    }
  };

  const sys = system.data;
  const host = hostOf(sys?.public_url);
  const providers = sys?.providers ?? [];

  return (
    <StandalonePage ambient>
      <div className={s.wrap}>
        <div className={s.col}>
          <div className={cx(s.card, out && s.out, busy.startsWith("sso") && s.gathering)}>
            <Logo className={s.mark} />
            <h1>{t("login.heading")}</h1>
            <div className={s.host}>{sys ? host : <Skeleton w={160} h={13} />}</div>
            {params.get("expired") && !err && (
              <div className={s.notice}>
                <Notice icon="clock">{t("login.expired")}</Notice>
              </div>
            )}
            {sys?.setup_required && (
              <div className={s.notice}>
                <Notice tone="warn" icon="gear" title={t("login.setupTitle")}>
                  {t("login.setupBody")} <code>ferret init</code>
                </Notice>
              </div>
            )}
            {err && (
              <div className={s.notice}>
                <Notice tone="err" icon="x">
                  {err}
                </Notice>
              </div>
            )}
            {!mfa ? (
              <>
                <div className={s.stack}>
                  {!sys && (
                    <>
                      <Skeleton h={42} r={6} />
                      <Skeleton h={42} r={6} />
                    </>
                  )}
                  {providers.map((p, i) => (
                    <a
                      key={p.id}
                      className={cx(btn.btn, btn.lg, i === 0 && btn.primary)}
                      href={`/auth/oidc/${encodeURIComponent(p.id)}/start?return_to=${encodeURIComponent(ret)}`}
                      onClick={() => setBusy(`sso:${p.id}`)}
                      aria-busy={busy === `sso:${p.id}` || undefined}
                    >
                      <Icon name="sso" />
                      <span>{busy === `sso:${p.id}` ? <>{t("login.redirecting", { name: p.name })} <Links /></> : t("login.sso", { name: p.name })}</span>
                      <span className={s.hint}>OIDC</span>
                    </a>
                  ))}
                  {sys?.passkey_login && webauthnSupported() && (
                    <Button size="lg" icon="passkey" onClick={passkey} disabled={!!busy}>
                      <span>{busy === "passkey" ? <>{t("login.waitPasskey")} <Links /></> : t("login.passkey")}</span>
                    </Button>
                  )}
                </div>
                {sys?.local_login && (
                  <>
                    {(providers.length > 0 || sys.passkey_login) && <div className={s.or}>{t("login.orLocal")}</div>}
                    <form className={s.form} onSubmit={local} style={providers.length === 0 && !sys.passkey_login ? { marginTop: 22 } : undefined}>
                      <LabeledInput label={t("login.username")} autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoCapitalize="none" spellCheck={false} />
                      <LabeledInput label={t("login.password")} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
                      <Button type="submit" variant={providers.length ? "default" : "primary"} busy={busy === "local"}>
                        {t("login.signIn")}
                      </Button>
                    </form>
                  </>
                )}
              </>
            ) : (
              <div className={s.step}>
                <p className="muted">{t("login.mfaBody", { user: username })}</p>
                {mfa.methods.includes("totp") && (
                  <form className={s.form} onSubmit={submitTotp}>
                    <LabeledInput
                      label={t("login.totp")}
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      autoFocus
                      mono
                      value={code}
                      onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 8))}
                      placeholder="123456"
                    />
                    <Button type="submit" variant="primary" busy={busy === "mfa"} disabled={code.length < 6}>
                      {t("login.verify")}
                    </Button>
                  </form>
                )}
                {mfa.methods.includes("webauthn") && mfa.webauthn && webauthnSupported() && (
                  <Button icon="passkey" onClick={mfaPasskey} busy={busy === "mfa-pk"} variant={mfa.methods.includes("totp") ? "default" : "primary"}>
                    {t("login.mfaPasskey")}
                  </Button>
                )}
                <Button variant="ghost" size="sm" onClick={() => { setMfa(null); setCode(""); setErr(""); }}>
                  {t("common.back")}
                </Button>
              </div>
            )}
          </div>
          <p className={s.foot}>{t("login.foot")}</p>
          {sys?.setup_required && (
            <p className={s.foot}>
              <Link to="/setup">{t("login.haveSetupToken")}</Link>
            </p>
          )}
        </div>
      </div>
    </StandalonePage>
  );
}

