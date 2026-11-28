import { useState } from "react";
import { useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import s from "../login/login.module.css";
import { StandalonePage, hostOf } from "../../app/Standalone";
import { useSession } from "../../app/session";
import { api, isApiError } from "../../api/client";
import { q, V1 } from "../../api/queries";
import { useT } from "../../i18n";
import { Button, Kv, Logo, Notice } from "../../ui";
import { useDocumentTitle } from "../../lib/hooks";

/**
 * Consent for `ferret login` (loopback redirect + PKCE). Assumed endpoint (contract only describes the
 * browser leg): POST /api/v1/cli/authorize {port, state, code_challenge, code_challenge_method} →
 * {redirect_url}; the SPA then navigates to the loopback URL.
 */
export default function CliLogin() {
  const t = useT();
  useDocumentTitle(t("cli.title"));
  const [params] = useSearchParams();
  const { me } = useSession();
  const system = useQuery(q.system());
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [done, setDone] = useState<"" | "ok" | "no">("");
  const port = params.get("port") ?? "";
  const valid = /^\d{2,5}$/.test(port) && !!params.get("state") && !!params.get("code_challenge");

  const allow = async () => {
    setBusy(true);
    setErr("");
    try {
      const r = await api.post<{ redirect_url: string }>(`${V1}/cli/authorize`, {
        port: Number(port),
        state: params.get("state"),
        code_challenge: params.get("code_challenge"),
        code_challenge_method: params.get("code_challenge_method") ?? "S256",
      });
      const u = new URL(r.redirect_url);
      if (u.hostname !== "127.0.0.1" && u.hostname !== "localhost") throw new Error("unexpected redirect");
      setDone("ok");
      location.assign(u.toString());
    } catch (e) {
      setErr(isApiError(e) ? e.message : e instanceof Error ? e.message : t("common.error"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <StandalonePage ambient host={hostOf(system.data?.public_url)}>
      <div className={s.wrap}>
        <div className={s.col}>
          <div className={s.card}>
            <Logo className={s.mark} />
            <h1>{t("cli.heading")}</h1>
            <div className={s.host}>{me.user.name}</div>
            <div className={s.step}>
              {!valid ? (
                <Notice tone="err" icon="x">{t("cli.invalid")}</Notice>
              ) : done === "ok" ? (
                <Notice tone="ok" icon="check" title={t("cli.doneTitle")}>{t("cli.doneBody")}</Notice>
              ) : done === "no" ? (
                <Notice icon="x" title={t("cli.deniedTitle")}>{t("cli.deniedBody")}</Notice>
              ) : (
                <>
                  <p className="muted">{t("cli.body")}</p>
                  <Kv items={[[t("cli.callback"), <code key="c">{`127.0.0.1:${port}`}</code>], [t("cli.grants"), t("cli.grantsVal")]]} />
                  {err && <Notice tone="err">{err}</Notice>}
                  <Button variant="primary" size="lg" icon="term" busy={busy} onClick={allow} data-autofocus>
                    {t("cli.allow")}
                  </Button>
                  <Button variant="ghost" onClick={() => setDone("no")}>{t("cli.deny")}</Button>
                </>
              )}
            </div>
          </div>
          <p className={s.foot}>{t("cli.foot")}</p>
        </div>
      </div>
    </StandalonePage>
  );
}
