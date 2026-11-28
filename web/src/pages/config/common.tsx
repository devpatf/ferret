import { useState, type KeyboardEvent } from "react";
import s from "./config.module.css";
import { Icon } from "../../ui";

/** Chip editor for string lists (logins, CIDRs, names). */
export function ListInput({ value, onChange, placeholder, label, mono = true }: { value: string[]; onChange: (v: string[]) => void; placeholder?: string; label: string; mono?: boolean }) {
  const [draft, setDraft] = useState("");
  const add = () => {
    const parts = draft.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    if (parts.length) onChange([...value, ...parts.filter((p) => !value.includes(p))]);
    setDraft("");
  };
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter" || e.key === "," || (e.key === " " && draft)) {
      e.preventDefault();
      add();
    } else if (e.key === "Backspace" && !draft && value.length) onChange(value.slice(0, -1));
  };
  return (
    <div className={s.chipInput}>
      {value.map((v) => (
        <span key={v} className={s.chipX} style={mono ? undefined : { fontFamily: "var(--sans)" }}>
          {v}
          <button type="button" aria-label={`Remove ${v}`} onClick={() => onChange(value.filter((x) => x !== v))}>
            <Icon name="x" />
          </button>
        </span>
      ))}
      <input value={draft} onChange={(e) => setDraft(e.target.value)} onKeyDown={onKey} onBlur={add} placeholder={value.length ? "" : placeholder} aria-label={label} />
    </div>
  );
}

/** "env:prod role:db pci" ⇄ {env: "prod", role: "db", pci: ""} */
export function tagsToList(tags: Record<string, string> | undefined | null): string[] {
  return Object.entries(tags ?? {}).map(([k, v]) => (v ? `${k}:${v}` : k));
}
export function listToTags(list: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const x of list) {
    const i = x.indexOf(":");
    if (i < 0) out[x] = "";
    else out[x.slice(0, i)] = x.slice(i + 1);
  }
  return out;
}
