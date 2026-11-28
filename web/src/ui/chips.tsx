import { useEffect, useRef, useState, type ReactNode } from "react";
import s from "./chips.module.css";
import { cx } from "./cx";
import { Icon } from "./Icon";
import { toast } from "./toast";
import { translate } from "../i18n";
import { avatarTint, initials } from "../lib/fmt";

export type Tone = "default" | "ok" | "warn" | "err" | "seal" | "accent";
const toneClass = (t?: Tone) => (t && t !== "default" ? s[t] : undefined);

export function Badge({ tone, icon, children, className, title }: { tone?: Tone; icon?: string; children: ReactNode; className?: string; title?: string }) {
  return (
    <span className={cx(s.badge, toneClass(tone), className)} title={title}>
      {icon && <Icon name={icon} />}
      {children}
    </span>
  );
}

export function Dot({ tone, live, breathe, label }: { tone?: Tone; live?: boolean; breathe?: boolean; label?: string }) {
  return <span className={cx(s.dot, toneClass(tone), live && s.live, breathe && s.breathe)} role={label ? "img" : undefined} aria-label={label} aria-hidden={label ? undefined : true} />;
}

export function Rec({ children = "REC" }: { children?: ReactNode }) {
  return (
    <span className={s.rec}>
      <Dot live />
      {children}
    </span>
  );
}

export function Tag({ k, v, children }: { k?: string; v?: string; children?: ReactNode }) {
  if (children) return <span className={s.tag}>{children}</span>;
  if (v === undefined || v === "") return <span className={s.tag}><b>{k}</b></span>;
  return (
    <span className={s.tag}>
      {k}:<b>{v}</b>
    </span>
  );
}

/**
 * A group name. IdP groups are namespaced by their provider ("corp:db-team") unless the provider maps
 * them; those get the provider prefix and an id icon so they read differently from local groups.
 * `providers` are the configured provider ids (a local group name may contain ":" too).
 */
export function GroupTag({ name, providers }: { name: string; providers: string[] }) {
  const i = name.indexOf(":");
  if (i > 0 && providers.includes(name.slice(0, i)))
    return (
      <span className={cx(s.tag, s.idpTag)} title={translate("common.idpGroup", { provider: name.slice(0, i) })}>
        <Icon name="id" size={12} />
        {name.slice(0, i)}:<b>{name.slice(i + 1)}</b>
      </span>
    );
  return <Tag k={name} />;
}

export function Tags({ tags, children }: { tags?: Record<string, string> | null; children?: ReactNode }) {
  return (
    <span className={s.tags}>
      {Object.entries(tags ?? {}).map(([k, v]) => (
        <Tag key={k} k={k} v={v} />
      ))}
      {children}
    </span>
  );
}

export function Chip({ icon, children }: { icon?: string; children: ReactNode }) {
  return (
    <span className={s.chn}>
      {icon && <Icon name={icon} />}
      {children}
    </span>
  );
}

export async function copyText(v: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(v);
    return true;
  } catch {
    // Fallback for insecure contexts (dev over http).
    const ta = document.createElement("textarea");
    ta.value = v;
    ta.setAttribute("readonly", "");
    ta.className = "sr-only";
    document.body.appendChild(ta);
    ta.select();
    const ok = (() => {
      try {
        return document.execCommand("copy");
      } catch {
        return false;
      }
    })();
    ta.remove();
    return ok;
  }
}

export function CopyButton({ value, label, onDark }: { value: string; label?: string; onDark?: boolean }) {
  const [done, setDone] = useState(false);
  const t = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(t.current), []);
  return (
    <button
      type="button"
      className={cx(s.copy, done && s.done, onDark && s.copyOnDark)}
      aria-label={label ?? translate("common.copy")}
      title={label ?? translate("common.copy")}
      onClick={async (e) => {
        e.stopPropagation();
        const ok = await copyText(value);
        setDone(true);
        window.clearTimeout(t.current);
        t.current = window.setTimeout(() => setDone(false), 1400);
        toast(ok ? translate("common.copied") : translate("common.copyFailed"), { icon: ok ? "check" : "x" });
      }}
    >
      <Icon name="copy" className={s.cp} />
      <Icon name="check" className={s.chk} />
    </button>
  );
}

function hexOf(v: string): string {
  // Accept hex, base64 or "sha256:<hex>": derive 6 bytes of hex for the comparison strip.
  const clean = v.replace(/^sha256:/i, "");
  if (/^[0-9a-f]{12,}$/i.test(clean)) return clean.toLowerCase();
  let h = "";
  for (let i = 0; i < clean.length && h.length < 12; i++) h += clean.charCodeAt(i).toString(16).padStart(2, "0");
  return h;
}

/** Hash chip: 6-cell comparison strip + shortened value with emphasised first/last blocks. */
export function HashChip({ value, prefix, full, className }: { value: string | undefined | null; prefix?: string; full?: boolean; className?: string }) {
  if (!value) return <span className="subtle">—</span>;
  const hex = hexOf(value);
  const bar = [0, 1, 2, 3, 4, 5].map((i) => parseInt(hex.substr(i * 2, 2), 16) % 8);
  const v = value.replace(/^sha256:/i, "");
  return (
    <span className={cx(s.hash, className)} title={value}>
      {prefix && <span className={s.pre}>{prefix}</span>}
      <span className={s.hbar} aria-hidden="true">
        {bar.map((b, i) => (
          <i key={i} className={s[`h${b}`]} />
        ))}
      </span>
      <code>
        {full || v.length <= 20 ? (
          v
        ) : (
          <>
            <b>{v.slice(0, 4)}</b>
            {v.slice(4, 8)}…{v.slice(-8, -4)}
            <b>{v.slice(-4)}</b>
          </>
        )}
      </code>
      <CopyButton value={value} />
    </span>
  );
}

/** Fingerprint chip: "ED25519 SHA256:abcd…wxyz". */
export function FingerprintChip({ fp, alg }: { fp: string | undefined | null; alg?: string }) {
  if (!fp) return <span className="subtle">—</span>;
  const body = fp.replace(/^SHA256:/, "");
  const short = body.length > 14 ? (
    <>
      <b>{body.slice(0, 4)}</b>
      {body.slice(4, 8)}…<b>{body.slice(-4)}</b>
    </>
  ) : (
    body
  );
  return (
    <span className={s.hash} title={fp}>
      {alg && <span className={s.pre}>{alg.replace(/^ssh-/, "").toUpperCase()}</span>}
      <code>SHA256:{short}</code>
      <CopyButton value={fp} />
    </span>
  );
}

/** Copyable shell command with prompt sign. */
export function CommandChip({ command, prompt = "$", multiline, className }: { command: string; prompt?: string; multiline?: boolean; className?: string }) {
  return (
    <div className={cx(s.cmd, multiline && s.cmdMulti, className)}>
      {prompt && <span className={s.p} aria-hidden="true">{prompt}</span>}
      <code>{command}</code>
      <CopyButton value={command} />
    </div>
  );
}

export function Avatar({ name, size }: { name: string | undefined | null; size?: "sm" | "md" }) {
  const tint = avatarTint(name);
  return (
    <span className={cx(s.avatar, tint ? s[`a${tint}`] : undefined, size === "sm" && s.avSm, size === "md" && s.avMd)} aria-hidden="true">
      {initials(name)}
    </span>
  );
}

export function Who({ name, size = "sm", children }: { name: string | undefined | null; size?: "sm" | "md"; children?: ReactNode }) {
  return (
    <span className={s.who}>
      <Avatar name={name} size={size} />
      <span>{children ?? name}</span>
    </span>
  );
}
