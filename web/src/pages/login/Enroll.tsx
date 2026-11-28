import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./login.module.css";
import { StandalonePage, hostOf } from "../../app/Standalone";
import { api, isApiError, setCsrfToken } from "../../api/client";
import { keys, q, V1 } from "../../api/queries";
import type { FlowOptions, Me, TotpEnrollment } from "../../api/types";
import { useT } from "../../i18n";
import { Button, Logo, Notice, SkeletonRows, toast } from "../../ui";
import { useDocumentTitle } from "../../lib/hooks";
import { createCredential, webauthnSupported } from "../../lib/webauthn";
import { TotpEnroll } from "./TotpEnroll";

/**
 * Restricted session (Me.mfa_enrollment_required): a local admin signed in with a password only. The
 * server allows nothing but /me, /me/mfa/* and logout until a second factor exists; finishing an
 * enrollment upgrades the session and answers with the new Me (new cookie and CSRF token).
 */
export default function Enroll({ me }: { me: Me }) {
  const t = useT();
  useDocumentTitle(t("enroll.title"));
  const qc = useQueryClient();
  const system = useQuery(q.system());
  const begin = useQuery({
    queryKey: ["totp-begin", "enroll"],
    queryFn: () => api.post<TotpEnrollment>(`${V1}/me/mfa/totp/begin`),
    staleTime: Infinity,
    gcTime: 0,
    retry: false,
  });
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState<"" | "totp" | "passkey" | "out">("");
  const [err, setErr] = useState("");

  const upgraded = (r: Me | unknown) => {
    const m = r as Partial<Me>;
    if (m && typeof m.csrf_token === "string" && m.user) {
      setCsrfToken(m.csrf_token);
      qc.setQueryData(keys.me, m as Me);
    } else void qc.invalidateQueries({ queryKey: keys.me });
    toast(t("enroll.done"), { icon: "shield" });
  };

  const totp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!begin.data) return;
    setBusy("totp");
    setErr("");
    try {
      upgraded(await api.post<Me>(`${V1}/me/mfa/totp/finish`, { enroll_id: begin.data.enroll_id, code }, { authRedirect: false }));
    } catch (x) {
      setErr(isApiError(x, "unauthorized") ? t("profile.wrongCode") : isApiError(x) ? x.message : t("common.error"));
      setBusy("");
    }
  };

  const passkey = async () => {
    setBusy("passkey");
    setErr("");
    try {
      const b = await api.post<FlowOptions>(`${V1}/me/mfa/webauthn/begin`);
      const credential = await createCredential(b);
      upgraded(await api.post<Me>(`${V1}/me/mfa/webauthn/finish`, { flow_id: b.flow_id, name: "Passkey", credential }, { authRedirect: false }));
    } catch (x) {
      setErr(x instanceof DOMException && x.name === "NotAllowedError" ? t("login.passkeyCancelled") : isApiError(x) ? x.message : t("common.error"));
      setBusy("");
    }
  };

  const logout = async () => {
    setBusy("out");
    try {
      await api.post(`${V1}/auth/logout`);
    } finally {
      qc.removeQueries({ queryKey: keys.me });
      location.assign("/login");
    }
  };

  return (
    <StandalonePage ambient>
      <div className={s.wrap}>
        <div className={s.col}>
          <div className={s.card}>
            <Logo className={s.mark} />
            <h1>{t("enroll.heading")}</h1>
            <div className={s.host}>
              {me.user.name} · {hostOf(system.data?.public_url)}
            </div>
            <div className={s.notice}>
              <Notice tone="warn" icon="shield">
                {t("enroll.body")}
              </Notice>
            </div>
            {err && (
              <div className={s.notice}>
                <Notice tone="err" icon="x">{err}</Notice>
              </div>
            )}
            <form className={s.form} style={{ marginTop: 18 }} onSubmit={totp}>
              {begin.isError ? (
                <Notice tone="err">{isApiError(begin.error) ? begin.error.message : t("common.error")}</Notice>
              ) : begin.data ? (
                <TotpEnroll e={begin.data} code={code} onCode={setCode} autoFocus />
              ) : (
                <SkeletonRows rows={3} h={40} />
              )}
              <div className={s.actions}>
                <Button type="submit" variant="primary" busy={busy === "totp"} disabled={code.length < 6 || !begin.data || !!busy}>
                  {t("login.verify")}
                </Button>
                {system.data?.passkey_login && webauthnSupported() && (
                  <Button icon="passkey" busy={busy === "passkey"} disabled={!!busy} onClick={() => void passkey()}>
                    {t("enroll.passkey")}
                  </Button>
                )}
                <Button variant="ghost" size="sm" busy={busy === "out"} onClick={() => void logout()}>
                  {t("shell.signOut")}
                </Button>
              </div>
            </form>
          </div>
        </div>
      </div>
    </StandalonePage>
  );
}
