import { forwardRef, useId, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from "react";
import { Link, type LinkProps } from "react-router";
import s from "./controls.module.css";
import { cx } from "./cx";
import { Icon } from "./Icon";

type Variant = "default" | "primary" | "ghost" | "danger" | "danger-solid";
type Size = "md" | "sm" | "lg";
interface BtnStyle {
  variant?: Variant;
  size?: Size;
  icon?: string;
  iconOnly?: boolean;
  block?: boolean;
  busy?: boolean;
}

function btnClass({ variant = "default", size = "md", iconOnly, block }: BtnStyle, extra?: string) {
  return cx(
    s.btn,
    variant === "primary" && s.primary,
    variant === "ghost" && s.ghost,
    variant === "danger" && s.danger,
    variant === "danger-solid" && s.dangerSolid,
    size === "sm" && s.sm,
    size === "lg" && s.lg,
    iconOnly && s.icon,
    block && s.block,
    extra,
  );
}

export const Button = forwardRef<HTMLButtonElement, BtnStyle & ButtonHTMLAttributes<HTMLButtonElement>>(function Button(
  { variant, size, icon, iconOnly, block, busy, className, children, type = "button", disabled, ...rest },
  ref,
) {
  return (
    <button ref={ref} type={type} className={btnClass({ variant, size, iconOnly, block }, className)} disabled={disabled || busy} aria-busy={busy || undefined} {...rest}>
      {icon && <Icon name={icon} />}
      {children}
      {busy && <Links />}
    </button>
  );
});

export function ButtonLink({ variant, size, icon, iconOnly, block, className, children, ...rest }: BtnStyle & LinkProps) {
  return (
    <Link className={btnClass({ variant, size, iconOnly, block }, className)} {...rest}>
      {icon && <Icon name={icon} />}
      {children}
    </Link>
  );
}

/** Loading motif: three chain links lighting up in turn. */
export function Links({ label }: { label?: string }) {
  return (
    <span className={s.links} role={label ? "status" : undefined} aria-label={label}>
      <i />
      <i />
      <i />
    </span>
  );
}

export function Field({ label, hint, error, children, className, htmlFor }: { label: ReactNode; hint?: ReactNode; error?: ReactNode; children: ReactNode; className?: string; htmlFor?: string }) {
  return (
    <div className={cx(s.field, className)}>
      <label className={s.fieldLabel} htmlFor={htmlFor}>
        {label}
      </label>
      {children}
      {error ? <span className={s.err} role="alert">{error}</span> : hint ? <span className={s.hint}>{hint}</span> : null}
    </div>
  );
}

/** Field that wires label → control with a generated id. */
export function LabeledInput({ label, hint, error, mono, className, ...rest }: { label: ReactNode; hint?: ReactNode; error?: ReactNode; mono?: boolean } & InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  return (
    <Field label={label} hint={hint} error={error} htmlFor={rest.id ?? id} className={className}>
      <Input id={rest.id ?? id} mono={mono} aria-invalid={error ? true : undefined} {...rest} />
    </Field>
  );
}

export const Input = forwardRef<HTMLInputElement, { mono?: boolean } & InputHTMLAttributes<HTMLInputElement>>(function Input({ mono, className, ...rest }, ref) {
  return <input ref={ref} className={cx(s.input, mono && s.mono, className)} {...rest} />;
});

export const Textarea = forwardRef<HTMLTextAreaElement, { mono?: boolean } & TextareaHTMLAttributes<HTMLTextAreaElement>>(function Textarea({ mono, className, ...rest }, ref) {
  return <textarea ref={ref} className={cx(s.input, mono && s.mono, className)} {...rest} />;
});

export function Select({ mono, className, children, ...rest }: { mono?: boolean } & SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select className={cx(s.input, mono && s.mono, className)} {...rest}>
      {children}
    </select>
  );
}

export function Segmented<V extends string>({ value, options, onChange, label, className }: { value: V; options: { value: V; label: ReactNode }[]; onChange: (v: V) => void; label: string; className?: string }) {
  return (
    <div className={cx(s.seg, className)} role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={o.value === value} onClick={() => onChange(o.value)}>
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Switch({ checked, onChange, label, description, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode; description?: ReactNode; disabled?: boolean }) {
  return (
    <label className={s.switch}>
      <input type="checkbox" role="switch" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span className={s.track} aria-hidden="true" />
      <span className={s.switchText}>
        <b>{label}</b>
        {description && <small>{description}</small>}
      </span>
    </label>
  );
}

export function Checkbox({ checked, onChange, children, disabled }: { checked: boolean; onChange: (v: boolean) => void; children: ReactNode; disabled?: boolean }) {
  return (
    <label className={s.check}>
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      {children}
    </label>
  );
}
