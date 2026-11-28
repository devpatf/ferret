import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./login.module.css";
import { StandalonePage, hostOf } from "../../app/Standalone";
import { api, isApiError, setCsrfToken } from "../../api/client";
import { keys, q, V1 } from "../../api/queries";
import type { Me } from "../../api/types";
import { useT } from "../../i18n";
import { Button, CopyButton, LabeledInput, Logo, Notice, Checkbox } from "../../ui";
import { useDocumentTitle } from "../../lib/hooks";

/**
 * First run: /setup?token=… (token printed by `ferret init`). Creates the first local admin.
 * Assumed endpoint (not in the contract yet): POST /api/v1/setup {token, username, password}
 * → Me, optionally with {verification_key} (K_0, shown exactly once).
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
  const [password, setPassword] = useState("");
  const [password2, setPassword2] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [vk, setVk] = useState<{ key: string; me: Me } | null>(null);
  const [saved, setSaved] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (password !== password2) {
      setErr(t("setup.mismatch"));
      return;
    }
    setBusy(true);
    setErr("");
    try {
      const r = await api.post<Me & { verification_key?: string; me?: Me }>(`${V1}/setup`, { token, username, password });
      const me = r.me ?? r;
      setCsrfToken(me.csrf_token);
      qc.setQueryData(keys.me, me);
      void qc.invalidateQueries({ queryKey: keys.system });
      if (r.verification_key) setVk({ key: r.verification_key, me });
      else nav("/profile?setup=1", { replace: true });
    } catch (x) {
      setErr(isApiError(x) ? x.message : t("common.error"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <StandalonePage ambient>
      <div className={s.wrap}>
        <div className={s.col}>
          <div className={s.card}>
            <Logo className={s.mark} />
            <h1>{vk ? t("setup.vkTitle") : t("setup.heading")}</h1>
            <div className={s.host}>{hostOf(system.data?.public_url)}</div>
            {err && (
              <div className={s.notice}>
                <Notice tone="err" icon="x">{err}</Notice>
              </div>
            )}
            {vk ? (
              <div className={s.secret}>
                <p className="muted">{t("setup.vkBody")}</p>
                <code>{vk.key}</code>
                <div className="row">
                  <CopyButton value={vk.key} /> <span className="small muted">{t("common.copy")}</span>
                </div>
                <Checkbox checked={saved} onChange={setSaved}>{t("setup.vkSaved")}</Checkbox>
                <Button variant="primary" disabled={!saved} onClick={() => nav("/profile?setup=1", { replace: true })}>
                  {t("setup.continue")}
                </Button>
              </div>
            ) : (
              <form className={s.form} onSubmit={submit} style={{ marginTop: 20 }}>
                <p className="muted">{t("setup.body")}</p>
                <LabeledInput label={t("setup.token")} mono value={token} onChange={(e) => setToken(e.target.value.trim())} required autoComplete="off" />
                <LabeledInput label={t("login.username")} value={username} onChange={(e) => setUsername(e.target.value)} required autoComplete="username" />
                <LabeledInput label={t("login.password")} type="password" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={12} autoComplete="new-password" hint={t("setup.pwHint")} />
                <LabeledInput label={t("setup.password2")} type="password" value={password2} onChange={(e) => setPassword2(e.target.value)} required autoComplete="new-password" />
                <Button type="submit" variant="primary" busy={busy}>
                  {t("setup.create")}
                </Button>
              </form>
            )}
          </div>
          <p className={s.foot}>{t("setup.foot")}</p>
        </div>
      </div>
    </StandalonePage>
  );
}
