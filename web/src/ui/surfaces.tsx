import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import s from "./surfaces.module.css";
import { cx } from "./cx";
import { Icon, Logo } from "./Icon";
import { Button } from "./controls";
import { CommandChip } from "./chips";
import { subscribeToasts, type ToastMsg } from "./toast";
import { translate } from "../i18n";

export const surfaceStyles = s;

export function Card({ children, className, as: As = "div", ...rest }: { children: ReactNode; className?: string; as?: "div" | "section" | "article" | "aside" } & Record<string, unknown>) {
  return (
    <As className={cx(s.card, className)} {...rest}>
      {children}
    </As>
  );
}
export function CardHeader({ title, children, id }: { title: ReactNode; children?: ReactNode; id?: string }) {
  return (
    <div className={s.cardH}>
      <h2 id={id}>{title}</h2>
      {children}
    </div>
  );
}
export function CardBody({ children, className, flush }: { children: ReactNode; className?: string; flush?: boolean }) {
  return <div className={cx(s.cardB, flush && s.flush, className)}>{children}</div>;
}

export function Kv({ items, four, className }: { items: [ReactNode, ReactNode][]; four?: boolean; className?: string }) {
  return (
    <dl className={cx(s.kv, four && s.kv4, className)}>
      {items.map(([k, v], i) => (
        <KvRow key={i} k={k} v={v} />
      ))}
    </dl>
  );
}
function KvRow({ k, v }: { k: ReactNode; v: ReactNode }) {
  return (
    <>
      <dt>{k}</dt>
      <dd>{v}</dd>
    </>
  );
}

export function TableWrap({ children, label }: { children: ReactNode; label?: string }) {
  return (
    <div className={s.tblWrap} role="region" aria-label={label} tabIndex={label ? 0 : undefined}>
      {children}
    </div>
  );
}
export const tableCls = { click: s.click, wrap: s.wrap, right: s.right };

export function PageHeader({ title, description, actions, crumbs }: { title: ReactNode; description?: ReactNode; actions?: ReactNode; crumbs?: ReactNode }) {
  return (
    <div className={s.ph}>
      <div>
        {crumbs && <div className={cx("label", s.crumbs)}>{crumbs}</div>}
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {actions && <div className={s.acts}>{actions}</div>}
    </div>
  );
}

export function SectionHeader({ title, sub, children, first, lead }: { title: ReactNode; sub?: ReactNode; children?: ReactNode; first?: boolean; lead?: ReactNode }) {
  return (
    <div className={cx(s.secH, first && s.first)}>
      {lead}
      <h2>{title}</h2>
      {sub && <span className={s.sub}>{sub}</span>}
      {children && <div className={s.end}>{children}</div>}
    </div>
  );
}

const FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';

/** Modal focus management: focus the first control, trap Tab, Escape closes, restore focus on unmount. */
function useModal(ref: React.RefObject<HTMLElement | null>, onClose: () => void) {
  const close = useRef(onClose);
  useEffect(() => {
    close.current = onClose;
  });
  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null;
    const el = ref.current;
    const first = el?.querySelector<HTMLElement>("[data-autofocus]") ?? el?.querySelector<HTMLElement>(FOCUSABLE);
    first?.focus({ preventScroll: true });
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        close.current();
      } else if (e.key === "Tab" && el) {
        const f = [...el.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((x) => x.offsetParent !== null);
        if (!f.length) return;
        const a = f[0]!;
        const b = f[f.length - 1]!;
        if (e.shiftKey && document.activeElement === a) {
          e.preventDefault();
          b.focus();
        } else if (!e.shiftKey && document.activeElement === b) {
          e.preventDefault();
          a.focus();
        }
      }
    };
    document.addEventListener("keydown", onKey, true);
    const ov = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKey, true);
      document.body.style.overflow = ov;
      prev?.focus?.({ preventScroll: true });
    };
  }, [ref]);
}

export function Drawer({ title, icon, onClose, children, footer, wide, label }: { title: ReactNode; icon?: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean; label?: string }) {
  const ref = useRef<HTMLElement>(null);
  useModal(ref, onClose);
  return createPortal(
    <>
      <div className={s.scrim} onClick={onClose} />
      <aside ref={ref} className={cx(s.drawer, wide && s.wide)} role="dialog" aria-modal="true" aria-label={label ?? (typeof title === "string" ? title : undefined)}>
        <div className={s.drawerH}>
          {icon}
          <h2>{title}</h2>
          <Button variant="ghost" iconOnly icon="x" aria-label={translate("common.close")} onClick={onClose} />
        </div>
        <div className={s.drawerB}>{children}</div>
        {footer && <div className={s.drawerF}>{footer}</div>}
      </aside>
    </>,
    document.body,
  );
}

export function Dialog({ title, onClose, children, footer, wide, closable = true }: { title: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean; closable?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useModal(ref, closable ? onClose : () => {});
  return createPortal(
    <>
      <div className={s.scrim} />
      <div className={s.dialogWrap} onMouseDown={(e) => e.target === e.currentTarget && closable && onClose()}>
        <div ref={ref} className={cx(s.dialog, wide && s.wide)} role="dialog" aria-modal="true" aria-labelledby={titleId}>
          <div className={s.dialogH}>
            <h2 id={titleId}>{title}</h2>
            {closable && <Button variant="ghost" size="sm" iconOnly icon="x" aria-label={translate("common.close")} onClick={onClose} />}
          </div>
          <div className={s.dialogB}>{children}</div>
          {footer && <div className={s.dialogF}>{footer}</div>}
        </div>
      </div>
    </>,
    document.body,
  );
}

export function ToastHost() {
  const [items, setItems] = useState<ToastMsg[]>([]);
  useEffect(
    () =>
      subscribeToasts((t) => {
        setItems((x) => [...x.slice(-2), t]);
        window.setTimeout(() => setItems((x) => x.filter((y) => y.id !== t.id)), t.ms ?? 2800);
      }),
    [],
  );
  return createPortal(
    <div className={s.toasts} aria-live="polite">
      {items.map((t) => (
        <div key={t.id} className={cx(s.toast, t.tone === "err" && s.err, t.tone === "warn" && s.warn)} role="status">
          {t.icon && <Icon name={t.icon} />}
          <span>{t.text}</span>
        </div>
      ))}
    </div>,
    document.body,
  );
}

export function Skeleton({ w = "100%", h = 14, className, r }: { w?: number | string; h?: number | string; className?: string; r?: number }) {
  return <span className={cx(s.skel, className)} style={{ width: w, height: h, borderRadius: r, display: "block" }} aria-hidden="true" />;
}

export function SkeletonRows({ rows = 5, h = 40 }: { rows?: number; h?: number }) {
  return (
    <div className="stack" aria-busy="true" aria-label={translate("common.loading")}>
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} h={h} r={8} />
      ))}
    </div>
  );
}

export function Empty({ title, children, command, action, icon }: { title: ReactNode; children?: ReactNode; command?: string; action?: ReactNode; icon?: string }) {
  return (
    <div className={s.empty}>
      <span className={s.mark}>{icon ? <Icon name={icon} size={28} /> : <Logo className="ic" />}</span>
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {command && <CommandChip className={s.emptyCmd} command={command} />}
      {action}
    </div>
  );
}

export function Notice({ tone, icon, children, title }: { tone?: "warn" | "err" | "ok" | "seal"; icon?: string; title?: ReactNode; children?: ReactNode }) {
  return (
    <div className={cx(s.notice, tone && s[tone])} role={tone === "err" ? "alert" : undefined}>
      <Icon name={icon ?? (tone === "err" ? "broken" : tone === "warn" ? "clock" : tone === "seal" ? "seal" : tone === "ok" ? "check" : "shield")} />
      <div>
        {title && <b>{title}</b>}
        {children && <span>{children}</span>}
      </div>
    </div>
  );
}

export function Randomart({ art, label }: { art: string; label?: string }) {
  return (
    <pre className={s.randomart} aria-label={label ?? translate("common.randomart")}>
      {art}
    </pre>
  );
}

export function JsonView({ value }: { value: unknown }) {
  const text = JSON.stringify(value, null, 2) ?? "";
  // Split into key and value tokens without using innerHTML.
  const parts: ReactNode[] = [];
  const re = /("(?:[^"\\]|\\.)*")(\s*:)?/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let i = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) parts.push(text.slice(last, m.index));
    if (m[2]) {
      parts.push(<span key={i++} className={s.k}>{m[1]}</span>, m[2]);
    } else parts.push(<span key={i++} className={s.s}>{m[1]}</span>);
    last = m.index + m[0].length;
  }
  parts.push(text.slice(last));
  return <pre className={s.json}>{parts}</pre>;
}

export function MenuItem({ icon, children, onClick, href }: { icon?: string; children: ReactNode; onClick?: () => void; href?: string }) {
  if (href)
    return (
      <a className={s.menuItem} href={href} role="menuitem">
        {icon && <Icon name={icon} />}
        {children}
      </a>
    );
  return (
    <button type="button" className={s.menuItem} onClick={onClick} role="menuitem">
      {icon && <Icon name={icon} />}
      {children}
    </button>
  );
}
