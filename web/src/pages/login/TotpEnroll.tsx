import s from "./login.module.css";
import { QrCode } from "../profile/QrCode";
import type { TotpEnrollment } from "../../api/types";
import { useT } from "../../i18n";
import { LabeledInput } from "../../ui";

/** QR code, manual secret and the first code of a TOTP enrollment (setup and MFA enrollment). */
export function TotpEnroll({ e, code, onCode, autoFocus }: { e: TotpEnrollment; code: string; onCode: (c: string) => void; autoFocus?: boolean }) {
  const t = useT();
  return (
    <div className={s.totp}>
      <div className={s.qr}>
        <QrCode value={e.otpauth_url} size={164} label={t("profile.qrLabel")} />
      </div>
      <p className="small muted">{t("profile.totpScan")}</p>
      <div>
        <div className="label">{t("profile.totpManual")}</div>
        <code className={s.totpSecret}>{e.secret.replace(/(.{4})/g, "$1 ").trim()}</code>
      </div>
      <LabeledInput
        label={t("login.totp")}
        className={s.codeField}
        mono
        inputMode="numeric"
        autoComplete="one-time-code"
        value={code}
        onChange={(ev) => onCode(ev.target.value.replace(/\D/g, "").slice(0, 8))}
        placeholder="123456"
        autoFocus={autoFocus}
      />
    </div>
  );
}
