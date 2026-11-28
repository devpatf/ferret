import { forwardRef, useEffect, useImperativeHandle, useRef } from "react";
import { Terminal, type ITerminalOptions } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { termTheme } from "./theme";
import s from "./term.module.css";
import { cx } from "../ui";

export interface XTermHandle {
  term: Terminal | null;
  write: (d: string | Uint8Array, cb?: () => void) => void;
  reset: () => void;
  fit: () => { cols: number; rows: number } | null;
  resize: (cols: number, rows: number) => void;
  focus: () => void;
}

interface Props {
  className?: string;
  readOnly?: boolean;
  /** fit to the container; the player instead sizes to the recording */
  autoFit?: boolean;
  onData?: (d: string) => void;
  onResize?: (cols: number, rows: number) => void;
  label?: string;
  options?: ITerminalOptions;
}

/**
 * xterm.js with the WebGL renderer when available. The DOM renderer injects <style> elements,
 * which a strict CSP (no 'unsafe-inline' styles) blocks, so WebGL is preferred.
 */
export const XTerm = forwardRef<XTermHandle, Props>(function XTerm({ className, readOnly, autoFit = true, onData, onResize, label, options }, ref) {
  const host = useRef<HTMLDivElement>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const cbs = useRef({ onData, onResize });
  useEffect(() => {
    cbs.current = { onData, onResize };
  });

  useImperativeHandle(ref, () => ({
    get term() {
      return termRef.current;
    },
    write: (d, cb) => termRef.current?.write(d, cb),
    reset: () => termRef.current?.reset(),
    fit: () => {
      const f = fitRef.current;
      const t = termRef.current;
      if (!f || !t) return null;
      try {
        f.fit();
      } catch {
        return null;
      }
      return { cols: t.cols, rows: t.rows };
    },
    resize: (c, r) => {
      try {
        termRef.current?.resize(Math.max(2, c), Math.max(1, r));
      } catch {
        /* ignore */
      }
    },
    focus: () => termRef.current?.focus(),
  }));

  useEffect(() => {
    const el = host.current;
    if (!el) return;
    const term = new Terminal({
      fontFamily: '"IBM Plex Mono", ui-monospace, Menlo, Consolas, monospace',
      fontSize: 13,
      lineHeight: 1.25,
      cursorBlink: !readOnly,
      disableStdin: !!readOnly,
      scrollback: 5000,
      allowProposedApi: false,
      convertEol: false,
      theme: termTheme(),
      ...options,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    termRef.current = term;
    fitRef.current = fit;
    let disposed = false;
    // WebGL renderer (lazy, optional).
    void import("@xterm/addon-webgl")
      .then(({ WebglAddon }) => {
        if (disposed) return;
        try {
          const gl = new WebglAddon();
          gl.onContextLoss(() => gl.dispose());
          term.loadAddon(gl);
        } catch {
          /* DOM renderer fallback */
        }
      })
      .catch(() => {});
    if (label) term.textarea?.setAttribute("aria-label", label);
    const d1 = term.onData((d) => cbs.current.onData?.(d));
    const d2 = term.onResize(({ cols, rows }) => cbs.current.onResize?.(cols, rows));
    let ro: ResizeObserver | undefined;
    if (autoFit) {
      const doFit = () => {
        try {
          fit.fit();
        } catch {
          /* not visible */
        }
      };
      void document.fonts?.ready.then(doFit);
      doFit();
      ro = new ResizeObserver(() => doFit());
      ro.observe(el);
    }
    const mo = new MutationObserver(() => {
      term.options.theme = termTheme();
    });
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    return () => {
      disposed = true;
      ro?.disconnect();
      mo.disconnect();
      d1.dispose();
      d2.dispose();
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return <div ref={host} className={cx(s.host, className)} />;
});
