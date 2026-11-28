import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useNavigate } from "react-router";
import { useQuery } from "@tanstack/react-query";
import s from "./palette.module.css";
import { useSession } from "./session";
import { q } from "../api/queries";
import { useT } from "../i18n";
import { Icon, copyText, surfaceStyles, toast } from "../ui";
import { toggleTheme } from "../lib/theme";
import { sep } from "../lib/fmt";

interface Item {
  id: string;
  group: string;
  icon: string;
  label: React.ReactNode;
  text: string;
  hint?: string;
  run: () => void;
}

export function Palette({ onClose }: { onClose: () => void }) {
  const t = useT();
  const nav = useNavigate();
  const { staff, admin, auditor } = useSession();
  const [query, setQuery] = useState("");
  const [sel, setSel] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const targets = useQuery(q.myTargets());
  const users = useQuery({ ...q.users(), enabled: admin });
  const sessions = useQuery({ ...q.liveSessions(), enabled: staff });

  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    input.current?.focus();
    return () => prev?.focus?.();
  }, []);

  const go = (path: string) => () => {
    onClose();
    nav(path, { viewTransition: true });
  };

  const items = useMemo<Item[]>(() => {
    const out: Item[] = [];
    const qq = query.trim().toLowerCase();
    const seqMatch = /^#?\s*(\d[\d\s\u202f]*)$/.exec(query.trim());
    if (auditor && seqMatch) {
      const n = Number((seqMatch[1] ?? "").replace(/[\s\u202f]/g, ""));
      if (n > 0) out.push({ id: "seq", group: t("palette.events"), icon: "list", label: t("palette.openEvent", { seq: sep(n) }), text: String(n), run: go(`/audit/${n}`) });
    }
    const actions: [string, string, string, boolean][] = [
      ["/targets", "server", t("nav.targets"), true],
      ["/requests", "inbox", t("nav.requests"), true],
      ["/profile", "key", t("shell.profile"), true],
      ["/sessions", "rec", t("nav.sessions"), staff],
      ["/audit", "list", t("nav.audit"), auditor],
      ["/integrity", "link", t("nav.integrity"), staff],
      ["/config/targets", "layers", t("nav.cfgTargets"), admin],
      ["/config/users", "user", t("nav.users"), admin],
      ["/config/groups", "users", t("nav.groups"), admin],
      ["/config/idp", "id", t("nav.idp"), admin],
      ["/config/policies", "rules", t("nav.policies"), admin],
      ["/config/policies?simulate=1", "sim", t("palette.simulate"), admin],
      ["/config/tickets", "ticket", t("nav.tickets"), admin],
      ["/settings", "gear", t("nav.settings"), staff],
    ];
    for (const [path, icon, label, ok] of actions)
      if (ok) out.push({ id: "a" + path, group: t("palette.actions"), icon, label, text: label, run: go(path) });
    out.push({ id: "theme", group: t("palette.actions"), icon: "moon", label: t("palette.toggleTheme"), text: t("palette.toggleTheme"), run: () => { toggleTheme(); onClose(); } });
    for (const mt of targets.data ?? []) {
      const login = mt.logins[0] ?? "root";
      out.push({
        id: "t" + mt.target.id,
        group: t("palette.targets"),
        icon: "server",
        label: <code>{mt.target.name}</code>,
        text: `${mt.target.name} ${Object.entries(mt.target.tags ?? {}).map(([k, v]) => `${k}:${v}`).join(" ")}`,
        hint: mt.access === "allowed" ? t("palette.connectAs", { login }) : t(`access.${mt.access}`),
        run: mt.access === "allowed" ? go(`/terminal?target=${encodeURIComponent(mt.target.name)}&login=${encodeURIComponent(login)}`) : go(`/targets?q=${encodeURIComponent(mt.target.name)}`),
      });
      out.push({
        id: "c" + mt.target.id,
        group: t("palette.targets"),
        icon: "copy",
        label: t("palette.copyCmd", { name: mt.target.name }),
        text: `copy ssh ${mt.target.name}`,
        hint: mt.jump_command,
        run: async () => {
          onClose();
          toast((await copyText(mt.jump_command)) ? t("common.copied") : t("common.copyFailed"));
        },
      });
    }
    for (const u of users.data ?? [])
      out.push({ id: "u" + u.id, group: t("palette.users"), icon: "user", label: u.name, text: `${u.name} ${u.email ?? ""} ${u.display_name ?? ""}`, hint: u.email, run: go(`/config/users?user=${encodeURIComponent(u.id)}`) });
    for (const ss of sessions.data ?? [])
      out.push({ id: "s" + ss.id, group: t("palette.sessions"), icon: "rec", label: <code>{`${ss.login}@${ss.target_name}`}</code>, text: `${ss.id} ${ss.user_name} ${ss.login}@${ss.target_name}`, hint: `${ss.user_name} · ${ss.id}`, run: go(`/sessions/${ss.id}`) });
    if (!qq) return out.filter((i) => i.group === t("palette.actions") || i.id === "seq").slice(0, 14).concat(out.filter((i) => i.group === t("palette.targets") && i.icon === "server").slice(0, 5));
    const words = qq.split(/\s+/);
    return out.filter((i) => words.every((w) => i.text.toLowerCase().includes(w))).slice(0, 40);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query, targets.data, users.data, sessions.data, staff, admin, t]);

  useEffect(() => setSel(0), [query]);
  useEffect(() => {
    listRef.current?.querySelector<HTMLElement>(`[data-i="${sel}"]`)?.scrollIntoView({ block: "nearest" });
  }, [sel]);

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setSel((x) => Math.min(items.length - 1, x + 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setSel((x) => Math.max(0, x - 1));
    } else if (e.key === "Enter") {
      e.preventDefault();
      items[sel]?.run();
    } else if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    }
  };

  let lastGroup = "";
  return createPortal(
    <>
      <div className={surfaceStyles.scrim} onClick={onClose} />
      <div className={s.wrap} onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
        <div className={s.box} role="dialog" aria-modal="true" aria-label={t("palette.title")}>
          <div className={s.inputRow}>
            <Icon name="search" />
            <input
              ref={input}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={onKey}
              placeholder={t("palette.placeholder")}
              role="combobox"
              aria-expanded="true"
              aria-controls="palette-list"
              aria-activedescendant={items[sel] ? `pi-${sel}` : undefined}
              aria-autocomplete="list"
            />
            <kbd>esc</kbd>
          </div>
          <ul className={s.list} id="palette-list" role="listbox" ref={listRef}>
            {items.length === 0 && <li className={s.empty}>{t("palette.nothing", { q: query })}</li>}
            {items.map((it, i) => {
              const head = it.group !== lastGroup;
              lastGroup = it.group;
              return (
                <li key={it.id} role="presentation">
                  {head && <div className={`label ${s.group}`}>{it.group}</div>}
                  <div id={`pi-${i}`} data-i={i} role="option" aria-selected={i === sel} className={s.item} onMouseMove={() => setSel(i)} onClick={() => it.run()}>
                    <Icon name={it.icon} />
                    <span>{it.label}</span>
                    {it.hint && <small>{it.hint}</small>}
                  </div>
                </li>
              );
            })}
          </ul>
          <div className={s.foot}>
            <span><kbd>↑</kbd> <kbd>↓</kbd> {t("palette.move")}</span>
            <span><kbd>↵</kbd> {t("palette.run")}</span>
            <span>{t("palette.seqHint")}</span>
          </div>
        </div>
      </div>
    </>,
    document.body,
  );
}
