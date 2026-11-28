import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate, Link } from "react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./shell.module.css";
import { useSession } from "./session";
import { useTitle } from "./title";
import { connectStream, onStream } from "./stream";
import { Palette } from "./Palette";
import { q, V1 } from "../api/queries";
import { api, saveResponse } from "../api/client";
import { useI18n, useT, LOCALES } from "../i18n";
import { Avatar, Button, Dot, Icon, Logo, MenuItem, Segmented, ThemeButton, cx, surfaceStyles, toast } from "../ui";
import { relative, seq as fseq } from "../lib/fmt";
import { useMedia } from "../lib/hooks";

export function Shell() {
  const session = useSession();
  const t = useT();
  const qc = useQueryClient();
  const loc = useLocation();
  const [sideOpen, setSideOpen] = useState(false);
  const [palette, setPalette] = useState(false);
  const mobile = useMedia("(max-width: 900px)");

  useEffect(() => connectStream(qc), [qc]);
  useEffect(() => {
    setSideOpen(false);
  }, [loc.pathname]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((p) => !p);
      } else if (e.key === "Escape") setSideOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const integrity = useQuery({ ...q.integrity(), enabled: session.staff });
  const broken = integrity.data?.broken;

  return (
    <div className={s.app}>
      <a className={s.skip} href="#main">
        {t("shell.skip")}
      </a>
      <Sidebar open={sideOpen} mobile={mobile} integrityState={broken ? "err" : integrity.data && !integrity.data.delivery_healthy ? "warn" : "ok"} />
      {sideOpen && <div className={s.scrim} onClick={() => setSideOpen(false)} />}
      <div className={s.main}>
        <TopBar onMenu={() => setSideOpen(true)} onSearch={() => setPalette(true)} />
        {broken && (
          <div className={s.alarm} role="alert">
            <Icon name="broken" />
            {integrity.data?.last_verify?.broken_at ? t("shell.broken", { seq: fseq(integrity.data.last_verify.broken_at) }) : t("shell.brokenNoSeq")}
            <span>{t("shell.brokenSub")}</span>
            <Link to="/integrity">{t("shell.openIntegrity")}</Link>
          </div>
        )}
        <main id="main" className={s.page} key={loc.pathname.split("/").slice(0, 3).join("/")} tabIndex={-1}>
          <Outlet />
        </main>
      </div>
      {palette && <Palette onClose={() => setPalette(false)} />}
    </div>
  );
}

function Sidebar({ open, mobile, integrityState }: { open: boolean; mobile: boolean; integrityState: "ok" | "warn" | "err" }) {
  const { staff, admin, auditor, approver, me } = useSession();
  const t = useT();
  const system = useQuery(q.system());
  const inbox = useQuery({ ...q.inbox("pending"), enabled: approver });
  const mine = useQuery(q.myRequests());
  const live = useQuery({ ...q.liveSessions(), enabled: staff });
  const pending = (inbox.data?.length ?? 0) + (mine.data?.filter((r) => r.status === "pending").length ?? 0);
  const liveN = live.data?.filter((x) => x.live !== false).length ?? 0;
  const v = system.data?.version;
  return (
    <aside className={cx(s.side, open && s.open)} aria-label={t("shell.navigation")} aria-hidden={mobile && !open ? true : undefined}>
      <Link className={s.brand} to="/targets" viewTransition>
        <Logo />
        ferret{v && <small>{v.startsWith("v") ? v : "v" + v}</small>}
      </Link>
      <nav className={s.nav} aria-label={t("shell.main")}>
        <div className="label">{t("nav.workspace")}</div>
        <NavItem to="/targets" icon="server" label={t("nav.targets")} />
        <NavItem to="/requests" icon="inbox" label={t("nav.requests")} count={pending || undefined} warn />
        {staff && (
          <>
            <div className="label">{t("nav.oversight")}</div>
            <NavItem to="/sessions" icon="rec" label={t("nav.sessions")} count={liveN ? t("nav.live", { n: liveN }) : undefined} />
            {auditor && <NavItem to="/audit" icon="list" label={t("nav.audit")} />}
            <NavItem to="/integrity" icon="link" label={t("nav.integrity")} state={<Dot tone={integrityState} label={t(`nav.integrity.${integrityState}`)} />} />
          </>
        )}
        {admin && (
          <>
            <div className="label">{t("nav.config")}</div>
            <NavItem to="/config/targets" icon="layers" label={t("nav.cfgTargets")} />
            <NavItem to="/config/users" icon="user" label={t("nav.users")} />
            <NavItem to="/config/groups" icon="users" label={t("nav.groups")} />
            <NavItem to="/config/idp" icon="id" label={t("nav.idp")} />
            <NavItem to="/config/policies" icon="rules" label={t("nav.policies")} />
            <NavItem to="/config/tickets" icon="ticket" label={t("nav.tickets")} />
            <NavItem to="/settings" icon="gear" label={t("nav.settings")} />
          </>
        )}
        {!admin && auditor && <NavItem to="/settings" icon="gear" label={t("nav.settings")} />}
      </nav>
      <div className={s.sideFoot}>
        <span>
          {t("shell.signedInVia")} <b>{methodLabel(me.method, me.user.source, system.data?.providers)}</b>
        </span>
        {me.auth_time && <span>{relative(me.auth_time)}</span>}
      </div>
    </aside>
  );
}

export function methodLabel(method: string, source: string, providers?: { id: string; name: string }[]): string {
  if (source?.startsWith("oidc:")) {
    const id = source.slice(5);
    return providers?.find((p) => p.id === id)?.name ?? id;
  }
  return method === "passkey" ? "Passkey" : method === "oidc" ? "SSO" : "local account";
}

function NavItem({ to, icon, label, count, warn, state }: { to: string; icon: string; label: string; count?: number | string; warn?: boolean; state?: React.ReactNode }) {
  return (
    <NavLink to={to} viewTransition end={to === "/targets"}>
      <Icon name={icon} />
      {label}
      {count !== undefined && <span className={cx(s.count, warn && s.warn)}>{count}</span>}
      {state && <span className={s.state}>{state}</span>}
    </NavLink>
  );
}

function TopBar({ onMenu, onSearch }: { onMenu: () => void; onSearch: () => void }) {
  const { title, sub } = useTitle();
  const { staff, auditor, admin } = useSession();
  const t = useT();
  return (
    <header className={s.top}>
      <Button variant="ghost" iconOnly icon="menu" className={s.menubtn} aria-label={t("shell.openNav")} onClick={onMenu} />
      <div className={s.crumb} aria-live="polite">
        {title}
        {sub && <span> / {sub}</span>}
      </div>
      <div className="grow" />
      <button type="button" className={s.search} onClick={onSearch} aria-label={t("palette.open")} aria-keyshortcuts="Meta+K Control+K">
        <Icon name="search" />
        <span>{t("palette.placeholderShort")}</span>
        <kbd>⌘K</kbd>
      </button>
      {staff && <IntegrityPill />}
      {auditor && !admin && <span className={s.rolechip}>{t("shell.readOnlyAuditor")}</span>}
      <ThemeButton />
      <UserMenu />
    </header>
  );
}

function IntegrityPill() {
  const t = useT();
  const integrity = useQuery(q.integrity());
  const [bump, setBump] = useState(0);
  useEffect(() => onStream((n) => n === "audit" && setBump((b) => b + 1)), []);
  const d = integrity.data;
  if (!d) return null;
  const bad = d.broken;
  const warn = !bad && !d.delivery_healthy;
  return (
    <Link className={cx(s.ipill, bad && s.bad, warn && s.warn)} to="/integrity" viewTransition title={warn ? t("shell.deliveryLag") : undefined}>
      <Icon name={bad ? "broken" : "link"} />
      <span className={s.ipillText}>{bad ? t("shell.chainBroken") : t("shell.chainIntact")}</span>
      <code key={bump} className={bump ? s.headBump : undefined}>
        {bad && d.last_verify?.broken_at ? fseq(d.last_verify.broken_at) : fseq(d.head.seq)}
      </code>
    </Link>
  );
}

function UserMenu() {
  const { me, role } = useSession();
  const t = useT();
  const { locale, setLocale } = useI18n();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const nav = useNavigate();
  const qc = useQueryClient();
  const system = useQuery(q.system());
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    const key = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", key);
    return () => {
      document.removeEventListener("mousedown", close);
      document.removeEventListener("keydown", key);
    };
  }, [open]);
  const name = me.user.display_name || me.user.name;
  return (
    <div className={s.usermenu} ref={ref}>
      <button type="button" className={s.userBtn} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((o) => !o)} aria-label={t("shell.userMenu", { name })}>
        <Avatar name={me.user.name} />
        <span className={s.uname}>{me.user.name}</span>
        <Icon name="chev" className="subtle" />
      </button>
      {open && (
        <div className={surfaceStyles.menu} role="menu">
          <div className={s.mh}>
            <span>
              <b>{name}</b> {me.user.email && <span className="subtle">{me.user.email}</span>}
            </span>
            <small>
              {methodLabel(me.method, me.user.source, system.data?.providers)} · {relative(me.auth_time)} · {t(`role.${role}`)}
            </small>
          </div>
          <div className="label" style={{ padding: "4px 10px" }}>
            {t("shell.language")}
          </div>
          <div className={s.menuSeg}>
            <Segmented label={t("shell.language")} value={locale} onChange={setLocale} options={LOCALES.map((l) => ({ value: l, label: l === "en" ? "English" : "Deutsch" }))} />
          </div>
          <MenuItem
            icon="key"
            onClick={() => {
              setOpen(false);
              nav("/profile");
            }}
          >
            {t("shell.profile")}
          </MenuItem>
          <MenuItem
            icon="download"
            onClick={async () => {
              setOpen(false);
              try {
                await saveResponse(await api.get<Response>(`${V1}/me/ssh-config`, undefined, { raw: true }), "ferret_ssh_config");
              } catch {
                toast(t("common.error"), { icon: "x", tone: "err" });
              }
            }}
          >
            {t("shell.sshConfig")}
          </MenuItem>
          <MenuItem
            icon="logout"
            onClick={async () => {
              setOpen(false);
              try {
                await api.post(`${V1}/auth/logout`);
              } finally {
                qc.clear();
                nav("/login", { replace: true });
              }
            }}
          >
            {t("shell.signOut")}
          </MenuItem>
        </div>
      )}
    </div>
  );
}
