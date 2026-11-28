import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router";
import s from "./standalone.module.css";
import { Logo, ThemeButton, cx } from "../ui";

/** The login ground: a few curved burrows; a short glowing segment (the trail) walks slowly through them. */
export function Ambient() {
  const [hidden, setHidden] = useState(false);
  useEffect(() => {
    const on = () => setHidden(document.visibilityState !== "visible");
    document.addEventListener("visibilitychange", on);
    return () => document.removeEventListener("visibilitychange", on);
  }, []);
  return (
    <svg className={cx(s.ambient, hidden && s.paused)} viewBox="0 0 1200 800" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
      <path className={s.burrow} d="M-40 170 C 180 120, 300 260, 470 250 S 720 120, 860 210 S 1080 330, 1260 280" />
      <path className={s.burrow} d="M-40 610 C 150 660, 320 520, 520 560 S 780 700, 940 610 S 1120 470, 1260 520" />
      <path className={s.burrow} d="M180 -30 C 220 120, 120 260, 210 400 S 330 640, 260 840" />
      <path className={s.burrow} d="M1010 -30 C 960 140, 1080 260, 1000 420 S 900 640, 980 840" />
      <circle className={s.chamber} cx="470" cy="250" r="16" />
      <circle className={s.chamber} cx="860" cy="210" r="11" />
      <circle className={s.chamber} cx="520" cy="560" r="12" />
      <circle className={s.chamber} cx="210" cy="400" r="14" />
      <circle className={s.chamber} cx="1000" cy="420" r="18" />
      <circle className={s.chamber} cx="940" cy="610" r="10" />
      <path className={s.trail} pathLength={1000} d="M-40 170 C 180 120, 300 260, 470 250 S 720 120, 860 210 S 1080 330, 1260 280" />
      <path className={cx(s.trail, s.t2)} pathLength={1000} d="M-40 610 C 150 660, 320 520, 520 560 S 780 700, 940 610 S 1120 470, 1260 520" />
      <path className={cx(s.trail, s.t3)} pathLength={1000} d="M1010 -30 C 960 140, 1080 260, 1000 420 S 900 640, 980 840" />
    </svg>
  );
}

export function StandalonePage({ children, ambient, host, right, brandTo }: { children: ReactNode; ambient?: boolean; host?: string; right?: ReactNode; brandTo?: string }) {
  return (
    <div className={s.std}>
      {ambient && <Ambient />}
      <div className={s.top}>
        {brandTo ? (
          <Link className={s.brand} to={brandTo}>
            <Logo />
            ferret
          </Link>
        ) : (
          <span className={s.brand}>
            <Logo />
            ferret
          </span>
        )}
        {host && <span className={s.host}>{host}</span>}
        <div className="grow" />
        {right}
        <ThemeButton />
      </div>
      {children}
    </div>
  );
}

/** Only same-origin absolute paths are accepted as return targets. */
export function safeReturn(v: string | null | undefined, fallback = "/targets"): string {
  if (!v || !v.startsWith("/") || v.startsWith("//") || v.startsWith("/\\")) return fallback;
  return v;
}

export function hostOf(url: string | undefined): string {
  if (!url) return location.host;
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}
