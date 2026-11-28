// A tiny ICU-like message formatter: "{name}" interpolation and one level of
// "{count, plural, =0 {…} one {…} other {…}}" with "#" for the number.

export type Vars = Record<string, string | number | undefined | null>;

const pluralCache = new Map<string, Intl.PluralRules>();
function pluralRules(locale: string): Intl.PluralRules {
  let p = pluralCache.get(locale);
  if (!p) {
    p = new Intl.PluralRules(locale);
    pluralCache.set(locale, p);
  }
  return p;
}

/** Finds the matching closing brace for the "{" at index start. */
function matchBrace(s: string, start: number): number {
  let depth = 0;
  for (let i = start; i < s.length; i++) {
    const c = s[i];
    if (c === "{") depth++;
    else if (c === "}") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function parseOptions(body: string): Map<string, string> {
  const out = new Map<string, string>();
  let i = 0;
  while (i < body.length) {
    while (i < body.length && /\s/.test(body[i] ?? "")) i++;
    let key = "";
    while (i < body.length && body[i] !== "{" && !/\s/.test(body[i] ?? "")) key += body[i++];
    while (i < body.length && /\s/.test(body[i] ?? "")) i++;
    if (body[i] !== "{") break;
    const end = matchBrace(body, i);
    if (end < 0) break;
    out.set(key, body.slice(i + 1, end));
    i = end + 1;
  }
  return out;
}

export function formatNumber(n: number, locale: string): string {
  return groupDigits(n, locale);
}

/** Thousands are grouped with a narrow no-break space (design: "#48 213"), independent of locale. */
export function groupDigits(n: number, _locale?: string): string {
  const neg = n < 0;
  const [int, frac] = String(Math.abs(n)).split(".");
  const g = (int ?? "").replace(/\B(?=(\d{3})+(?!\d))/g, "\u202f");
  return (neg ? "-" : "") + g + (frac ? "." + frac : "");
}

export function formatMessage(msg: string, vars: Vars | undefined, locale: string): string {
  if (!msg.includes("{")) return msg;
  let out = "";
  let i = 0;
  while (i < msg.length) {
    const c = msg[i];
    if (c !== "{") {
      out += c;
      i++;
      continue;
    }
    const end = matchBrace(msg, i);
    if (end < 0) {
      out += msg.slice(i);
      break;
    }
    const inner = msg.slice(i + 1, end);
    const comma = inner.indexOf(",");
    if (comma < 0) {
      const v = vars?.[inner.trim()];
      out += v === undefined || v === null ? "" : typeof v === "number" ? groupDigits(v) : v;
    } else {
      const name = inner.slice(0, comma).trim();
      const rest = inner.slice(comma + 1);
      const comma2 = rest.indexOf(",");
      const kind = rest.slice(0, comma2).trim();
      const body = rest.slice(comma2 + 1);
      const raw = vars?.[name];
      const opts = parseOptions(body);
      if (kind === "plural") {
        const n = typeof raw === "number" ? raw : Number(raw ?? 0);
        const pick = opts.get(`=${n}`) ?? opts.get(pluralRules(locale).select(n)) ?? opts.get("other") ?? "";
        out += formatMessage(pick.replace(/#/g, groupDigits(n)), vars, locale);
      } else if (kind === "select") {
        const pick = opts.get(String(raw)) ?? opts.get("other") ?? "";
        out += formatMessage(pick, vars, locale);
      } else {
        out += raw ?? "";
      }
    }
    i = end + 1;
  }
  return out;
}
