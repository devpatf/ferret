import type { ITheme } from "@xterm/xterm";
import { cssColorToHex } from "./color";

function v(style: CSSStyleDeclaration, name: string, fallback: string): string {
  const raw = style.getPropertyValue(name).trim();
  return raw ? cssColorToHex(raw) : fallback;
}

/** Terminal theme from the design tokens (the terminal is dark in both themes). */
export function termTheme(): ITheme {
  const st = getComputedStyle(document.documentElement);
  const bg = v(st, "--term-bg", "#1d1f2b");
  const fg = v(st, "--term-fg", "#e3e4ea");
  return {
    background: bg,
    foreground: fg,
    cursor: fg,
    cursorAccent: bg,
    selectionBackground: v(st, "--term-accent", "#9aa2f2") + "55",
    black: "#2a2c3a",
    red: "#f08f86",
    green: v(st, "--term-ok", "#7ed6a2"),
    yellow: v(st, "--term-warn", "#e8c07a"),
    blue: "#8fb3f5",
    magenta: "#c8a2f0",
    cyan: "#7fd3d6",
    white: "#d6d8e0",
    brightBlack: v(st, "--term-dim", "#8a8da0"),
    brightRed: "#ffa79f",
    brightGreen: "#a1e8bd",
    brightYellow: "#f3d79c",
    brightBlue: "#aec8fb",
    brightMagenta: "#dcc0f7",
    brightCyan: "#a3e4e6",
    brightWhite: "#f5f6fa",
  };
}
