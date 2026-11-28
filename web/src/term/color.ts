// oklch() → #rrggbb so the xterm theme does not depend on the browser's color parsing.

function linToSrgb(x: number): number {
  const v = x <= 0.0031308 ? 12.92 * x : 1.055 * Math.pow(x, 1 / 2.4) - 0.055;
  return Math.round(Math.min(1, Math.max(0, v)) * 255);
}

export function oklchToHex(l: number, c: number, hDeg: number, alpha = 1): string {
  const h = (hDeg * Math.PI) / 180;
  const a = c * Math.cos(h);
  const b = c * Math.sin(h);
  const l_ = l + 0.3963377774 * a + 0.2158037573 * b;
  const m_ = l - 0.1055613458 * a - 0.0638541728 * b;
  const s_ = l - 0.0894841775 * a - 1.291485548 * b;
  const L = l_ ** 3;
  const M = m_ ** 3;
  const S = s_ ** 3;
  const r = 4.0767416621 * L - 3.3077115913 * M + 0.2309699292 * S;
  const g = -1.2684380046 * L + 2.6097574011 * M - 0.3413193965 * S;
  const bl = -0.0041960863 * L - 0.7034186147 * M + 1.707614701 * S;
  const hex = [linToSrgb(r), linToSrgb(g), linToSrgb(bl)].map((x) => x.toString(16).padStart(2, "0")).join("");
  return alpha < 1 ? `#${hex}${Math.round(alpha * 255).toString(16).padStart(2, "0")}` : `#${hex}`;
}

/** Parses "oklch(0.2 0.016 270)" or "oklch(0.2 0.016 270 / 0.5)"; returns other colors unchanged. */
export function cssColorToHex(css: string): string {
  const m = /oklch\(\s*([\d.]+)(%?)\s+([\d.]+)\s+([\d.]+)(?:\s*\/\s*([\d.]+)(%?))?\s*\)/i.exec(css.trim());
  if (!m) return css.trim();
  const l = parseFloat(m[1] ?? "0") / (m[2] ? 100 : 1);
  const alpha = m[5] ? parseFloat(m[5]) / (m[6] ? 100 : 1) : 1;
  return oklchToHex(l, parseFloat(m[3] ?? "0"), parseFloat(m[4] ?? "0"), alpha);
}
