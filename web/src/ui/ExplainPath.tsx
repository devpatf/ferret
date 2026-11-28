import { useEffect, useState, type ReactNode } from "react";
import s from "./xpath.module.css";
import { cx } from "./cx";
import { Icon } from "./Icon";
import { Dot } from "./chips";
import { useReducedMotion } from "../lib/hooks";

export type StepState = "ok" | "fail" | "warn" | "skip" | "seal";
export interface Step {
  state: StepState;
  title: ReactNode;
  detail?: ReactNode;
  list?: { state: StepState; text: ReactNode }[];
}

const ICON: Record<StepState, string> = { ok: "check", fail: "x", warn: "bang", skip: "dash", seal: "seal" };

/**
 * Explain path (Identity → Rules → Login → Conditions → Decision). Steps appear one after another
 * (stagger ms); with reduced motion they appear at once in their final state.
 */
export function ExplainPath({ steps, stagger = 80, mono, className, onDone }: { steps: Step[]; stagger?: number; mono?: boolean; className?: string; onDone?: () => void }) {
  const reduced = useReducedMotion();
  const [shown, setShown] = useState(reduced || stagger === 0 ? steps.length : 0);
  useEffect(() => {
    if (reduced || stagger === 0) {
      setShown(steps.length);
      onDone?.();
      return;
    }
    setShown(0);
    const timers = steps.map((_, i) => window.setTimeout(() => setShown(i + 1), i * stagger));
    const done = window.setTimeout(() => onDone?.(), steps.length * stagger + 40);
    return () => {
      timers.forEach(clearTimeout);
      clearTimeout(done);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [steps, stagger, reduced]);
  return (
    <ol className={cx(s.xpath, mono && s.monoP, className)} aria-live="polite">
      {steps.slice(0, shown).map((st, i) => (
        <li key={i} className={cx(s[st.state], s.in)}>
          <span className={s.si}>
            <Icon name={ICON[st.state]} />
          </span>
          <div>
            <h4>{st.title}</h4>
            {st.detail && <p>{st.detail}</p>}
            {st.list && (
              <ul>
                {st.list.map((x, k) => (
                  <li key={k}>
                    <Dot tone={x.state === "fail" ? "err" : x.state === "skip" ? undefined : x.state === "seal" ? "seal" : x.state} />
                    <span>{x.text}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </li>
      ))}
    </ol>
  );
}

export function DecisionBox({ kind, title, children }: { kind: "allow" | "deny" | "wait"; title: ReactNode; children?: ReactNode }) {
  return (
    <div className={cx(s.decision, kind === "deny" && s.deny, kind === "wait" && s.wait)} role="status">
      <Icon name={kind === "allow" ? "check" : kind === "deny" ? "x" : "clock"} />
      <div>
        <h3>{title}</h3>
        {children && <p>{children}</p>}
      </div>
    </div>
  );
}
