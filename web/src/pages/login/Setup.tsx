import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./login.module.css";
import { StandalonePage, hostOf } from "../../app/Standalone";
import { api, isApiError, setCsrfToken } from "../../api/client";
import { keys, q, V1 } from "../../api/queries";
import type { Me, SetupBegin } from "../../api/types";
import { useT } from "../../i18n";
import { Button, LabeledInput, Logo, Notice } from "../../ui";
import { useDocumentTitle } from "../../lib/hooks";
import { createCredential, webauthnSupported } from "../../lib/webauthn";
import { TotpEnroll } from "./TotpEnroll";

/**
 * First run: /setup?token=… (token printed in the server log). Creates the first local admin in two
 * steps: POST /setup/begin {token, username} → {setup_id, totp, webauthn|null}, then POST /setup/finish
 * {token, setup_id, password, totp | webauthn} → Me. A second factor is mandatory; passkeys are offered
 * only when the server has WebAuthn (public_url with a domain name).
 */
export default function Setup() {
  const t = useT();
  useDocumentTitle(t("setup.title"));
  const [params] = useSearchParams();
  const nav = useNavigate();
  const qc = useQueryClient();
  const system = useQuery(q.system());
  const [token, setToken] = useState(params.get("token") ?? "");
  const [username, setUsername] = useState("admin");
  const [begin, setBegin] = useState<SetupBegin | null>(null);
  const [password, setPassword] = useState("");
  const [password2, setPassword2] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState<"" | "begin" | "totp" | "passkey">("");
  const [err, setErr] = useState("");

  const fail = (x: unknown) => {
    if (isApiError(x, "forbidden")) setErr(t("setup.badToken"));
    else if (isApiError(x, "unauthorized")) setErr(t("profile.wrongCode"));
    else if (isApiError(x, "not_found")) {
      setErr(t("setup.expired"));
      setBegin(null);
    } else if (x instanceof DOMException && x.name === "NotAllowedError") setErr(t("login.passkeyCancelled"));
    else setErr(isApiError(x) ? x.message : t("common.error"));
  };

  const start = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy("begin");
    setErr("");
    try {
      setBegin(await api.post<SetupBegin>(`${V1}/setup/begin`, { token, username }));
      setCode("");
    } catch (x) {
      fail(x);
    } finally {
      setBusy("");
    }
  };

  const finish = async (factor: "totp" | "passkey") => {
    if (!begin) return;
    if (password !== password2) {
      setErr(t("setup.mismatch"));
      return;
    }
    setBusy(factor);
    setErr("");
    try {
      const second =
        factor === "totp" ? { totp: code } : { webauthn: { flow_id: begin.webauthn!.flow_id, credential: await createCredential(begin.webauthn!) } };
      const me = await api.post<Me>(`${V1}/setup/finish`, { token, setup_id: begin.setup_id, password, ...second }, { authRedirect: false });
      setCsrfToken(me.csrf_token);
      qc.setQueryData(keys.me, me);
      void qc.invalidateQueries({ queryKey: keys.system });
      nav("/targets", { replace: true });
    } catch (x) {
      fail(x);
    } finally {
      setBusy("");
    }
  };

  const pwOk = password.length >= 12 && password === password2;
  const passkeys = !!begin?.webauthn && webauthnSupported();

  return (
    <StandalonePage ambient>
      <div className={s.wrap}>
        <div className={s.col}>
          <div className={s.card}>
            <Logo className={s.mark} />
            <h1>{t("setup.heading")}</h1>
            <div className={s.host}>{hostOf(system.data?.public_url)}</div>
            {err && (
              <div className={s.notice}>
                <Notice tone="err" icon="x">{err}</Notice>
              </div>
            )}
            {!begin ? (
              <form className={s.form} onSubmit={start} style={{ marginTop: 20 }}>
                <p className="muted">{t("setup.body")}</p>
                <LabeledInput label={t("setup.token")} mono value={token} onChange={(e) => setToken(e.target.value.trim())} required autoComplete="off" />
                <LabeledInput label={t("login.username")} value={username} onChange={(e) => setUsername(e.target.value)} required autoComplete="username" />
                <Button type="submit" variant="primary" busy={busy === "begin"} disabled={!token || !username}>
                  {t("setup.next")}
                </Button>
              </form>
            ) : (
              <form
                className={s.form}
                style={{ marginTop: 20 }}
                onSubmit={(e) => {
                  e.preventDefault();
                  void finish("totp");
                }}
              >
                <p className="muted">{t("setup.factorBody", { user: username })}</p>
                <LabeledInput label={t("login.password")} type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} autoComplete="new-password" hint={t("setup.pwHint")} autoFocus />
                <LabeledInput label={t("setup.password2")} type="password" value={password2} onChange={(e) => setPassword2(e.target.value)} required autoComplete="new-password" />
                <div className="label">{t("setup.secondFactor")}</div>
                <TotpEnroll e={begin.totp} code={code} onCode={setCode} />
                <div className={s.actions}>
                  <Button type="submit" variant="primary" busy={busy === "totp"} disabled={!pwOk || code.length < 6 || !!busy}>
                    {t("setup.create")}
                  </Button>
                  {passkeys && (
                    <Button icon="passkey" busy={busy === "passkey"} disabled={!pwOk || !!busy} onClick={() => void finish("passkey")}>
                      {t("setup.withPasskey")}
                    </Button>
                  )}
                  <Button variant="ghost" size="sm" onClick={() => { setBegin(null); setErr(""); }} disabled={!!busy}>
                    {t("common.back")}
                  </Button>
                </div>
              </form>
            )}
          </div>
          <p className={s.foot}>{t("setup.foot")}</p>
        </div>
      </div>
    </StandalonePage>
  );
}
