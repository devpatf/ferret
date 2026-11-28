import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, isApiError, onPendingDualControl, onReauthRequired, setCsrfToken } from "../api/client";
import { q, V1, keys } from "../api/queries";
import type { FlowOptions, Me } from "../api/types";
import { useT, translate } from "../i18n";
import { Button, Dialog, LabeledInput, Notice, toast } from "../ui";
import { getAssertion, webauthnSupported } from "../lib/webauthn";
import { useOptionalSession } from "./session";

let pending: ((ok: boolean) => void) | null = null;

/** Mounts the re-auth dialog (API answered reauth_required) and the dual-control toast. */
export function ApiHandlers() {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    onReauthRequired(
      () =>
        new Promise<boolean>((resolve) => {
          pending?.(false);
          pending = resolve;
          setOpen(true);
        }),
    );
    onPendingDualControl(() => toast(translate("dual.pendingToast"), { icon: "users", tone: "warn", ms: 5000 }));
    return () => {
      onReauthRequired(null);
      onPendingDualControl(null);
    };
  }, []);
  if (!open) return null;
  return (
    <ReauthDialog
      onDone={(ok) => {
        setOpen(false);
        pending?.(ok);
        pending = null;
      }}
    />
  );
}

function ReauthDialog({ onDone }: { onDone: (ok: boolean) => void }) {
  const t = useT();
  const session = useOptionalSession();
  const qc = useQueryClient();
  const system = useQuery(q.system());
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [busy, setBusy] = useState<"" | "pw" | "pk">("");
  const [err, setErr] = useState("");
  const me = session?.me;
  const sso = session?.sso;
  const provider = me?.user.source.startsWith("oidc:") ? me.user.source.slice(5) : system.data?.providers[0]?.id;
  const providerName = system.data?.providers.find((p) => p.id === provider)?.name ?? provider;

  const finish = (m: Me) => {
    setCsrfToken(m.csrf_token);
    qc.setQueryData(keys.me, m);
    toast(t("reauth.ok"), { icon: "shield" });
    onDone(true);
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy("pw");
    setErr("");
    try {
      finish(await api.post<Me>(`${V1}/auth/reauth`, { password, totp: totp || undefined }, { reauth: false, authRedirect: false }));
    } catch (x) {
      setErr(isApiError(x) ? x.message : t("common.error"));
    } finally {
      setBusy("");
    }
  };

  const passkey = async () => {
    setBusy("pk");
    setErr("");
    try {
      // assertion for the logged-in user's own credentials (the usernameless passkey login flow is separate)
      const begin = await api.post<FlowOptions>(`${V1}/auth/webauthn/begin`, {}, { reauth: false });
      const credential = await getAssertion(begin);
      finish(await api.post<Me>(`${V1}/auth/reauth`, { webauthn: { flow_id: begin.flow_id, credential } }, { reauth: false, authRedirect: false }));
    } catch (x) {
      setErr(isApiError(x) ? x.message : t("reauth.passkeyFailed"));
    } finally {
      setBusy("");
    }
  };

  return (
    <Dialog title={t("reauth.title")} onClose={() => onDone(false)}>
      <p>{t("reauth.body")}</p>
      {err && <Notice tone="err">{err}</Notice>}
      {sso && provider ? (
        <Button
          variant="primary"
          size="lg"
          icon="sso"
          block
          onClick={() => {
            onDone(false);
            location.assign(`/auth/oidc/${encodeURIComponent(provider)}/start?reauth=1&return_to=${encodeURIComponent(location.pathname + location.search)}`);
          }}
        >
          {t("reauth.sso", { provider: providerName ?? "SSO" })}
        </Button>
      ) : (
        <form onSubmit={submit} className="stack">
          <LabeledInput label={t("login.password")} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required data-autofocus />
          {me?.mfa.totp && <LabeledInput label={t("login.totp")} inputMode="numeric" autoComplete="one-time-code" mono value={totp} onChange={(e) => setTotp(e.target.value.replace(/\D/g, "").slice(0, 8))} placeholder="123456" />}
          <Button type="submit" variant="primary" busy={busy === "pw"} block>
            {t("reauth.confirm")}
          </Button>
        </form>
      )}
      {webauthnSupported() && (me?.mfa.passkeys ?? 0) > 0 && (
        <Button icon="passkey" onClick={passkey} busy={busy === "pk"} block>
          {t("reauth.passkey")}
        </Button>
      )}
    </Dialog>
  );
}
