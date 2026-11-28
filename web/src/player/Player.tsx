import { forwardRef, useCallback, useEffect, useImperativeHandle, useMemo, useRef, useState } from "react";
import s from "./player.module.css";
import { buildTimeline, indexAt, realToVirtual, segments, virtualToReal, type Cast, type Timeline } from "./cast";
import { XTerm, type XTermHandle } from "../term/XTerm";
import { Icon, Links, cx } from "../ui";
import { clock } from "../lib/fmt";
import { useT } from "../i18n";
import { useReducedMotion } from "../lib/hooks";

export interface PlayerMarker {
  /** real offset (s) */
  t: number;
  label: string;
  tone: number;
}
export interface PlayerHandle {
  seekReal: (t: number, play?: boolean) => void;
  toggle: () => void;
}
interface Props {
  cast: Cast | null;
  error?: string;
  markers?: PlayerMarker[];
  hits?: number[];
  realEnd?: number;
  onTime?: (real: number) => void;
}

const SPEEDS = [1, 2, 8];

export const Player = forwardRef<PlayerHandle, Props>(function Player({ cast, error, markers = [], hits = [], realEnd, onTime }, ref) {
  const t = useT();
  const reduced = useReducedMotion();
  const xt = useRef<XTermHandle>(null);
  const [skipIdle, setSkipIdle] = useState(true);
  const [speed, setSpeed] = useState(1);
  const [playing, setPlaying] = useState(false);
  const [now, setNow] = useState(0); // virtual time
  const cur = useRef(0);
  const applied = useRef(0);
  const raf = useRef(0);
  const last = useRef(0);
  const markerEls = useRef<(HTMLButtonElement | null)[]>([]);
  const onTimeRef = useRef(onTime);
  useEffect(() => {
    onTimeRef.current = onTime;
  });

  const idle = cast?.header.idle_time_limit ?? 2;
  const tl: Timeline | null = useMemo(() => (cast ? buildTimeline(cast.events, skipIdle ? idle : Infinity, realEnd) : null), [cast, skipIdle, idle, realEnd]);
  const tlRef = useRef(tl);

  const render = useCallback((v: number) => {
    const timeline = tlRef.current;
    const term = xt.current;
    if (!timeline || !term) return;
    const idx = indexAt(timeline, v);
    if (idx < applied.current) {
      term.reset();
      if (cast) term.resize(cast.header.width, cast.header.height);
      applied.current = 0;
    }
    if (idx > applied.current) {
      for (const seg of segments(timeline, applied.current, idx)) {
        if (seg.kind === "out") term.write(seg.data);
        else term.resize(seg.cols, seg.rows);
      }
      applied.current = idx;
    }
    cur.current = v;
    setNow(v);
    onTimeRef.current?.(virtualToReal(timeline, v));
  }, [cast]);

  // timeline switch (idle skip toggled): keep the real position
  useEffect(() => {
    const prev = tlRef.current;
    const real = prev ? virtualToReal(prev, cur.current) : 0;
    tlRef.current = tl;
    if (tl) {
      applied.current = Number.MAX_SAFE_INTEGER; // force full replay
      render(realToVirtual(tl, real));
    }
  }, [tl, render]);

  // init terminal size
  useEffect(() => {
    if (cast) {
      xt.current?.resize(cast.header.width, cast.header.height);
    }
  }, [cast]);

  const stop = useCallback(() => {
    cancelAnimationFrame(raf.current);
    setPlaying(false);
  }, []);

  const loop = useCallback(
    (ts: number) => {
      const timeline = tlRef.current;
      if (!timeline) return;
      const dt = ts - last.current;
      last.current = ts;
      const prev = cur.current;
      const next = Math.min(timeline.duration, prev + (dt / 1000) * speedRef.current);
      // highlight markers when the playhead passes them
      markersRef.current.forEach((m, k) => {
        const mv = realToVirtual(timeline, m.t);
        if (mv > prev && mv <= next) {
          const el = markerEls.current[k];
          if (el) {
            el.classList.remove(s.hit!);
            void el.offsetWidth;
            el.classList.add(s.hit!);
          }
        }
      });
      render(next);
      if (next >= timeline.duration) {
        setPlaying(false);
        return;
      }
      raf.current = requestAnimationFrame(loop);
    },
    [render],
  );
  const speedRef = useRef(speed);
  const markersRef = useRef(markers);
  useEffect(() => {
    speedRef.current = speed;
    markersRef.current = markers;
  });

  const play = useCallback(() => {
    const timeline = tlRef.current;
    if (!timeline) return;
    if (cur.current >= timeline.duration) render(0);
    setPlaying(true);
    last.current = performance.now();
    cancelAnimationFrame(raf.current);
    raf.current = requestAnimationFrame(loop);
  }, [loop, render]);

  const toggle = useCallback(() => (playing ? stop() : play()), [playing, stop, play]);

  useEffect(() => () => cancelAnimationFrame(raf.current), []);
  // pause in hidden tabs
  useEffect(() => {
    const on = () => document.visibilityState !== "visible" && stop();
    document.addEventListener("visibilitychange", on);
    return () => document.removeEventListener("visibilitychange", on);
  }, [stop]);
  // autoplay once loaded (not with reduced motion)
  const started = useRef(false);
  useEffect(() => {
    if (tl && !started.current) {
      started.current = true;
      if (!reduced) play();
      else render(tl.duration);
    }
  }, [tl, reduced, play, render]);

  useImperativeHandle(ref, () => ({
    seekReal: (real, andPlay) => {
      const timeline = tlRef.current;
      if (!timeline) return;
      render(realToVirtual(timeline, real));
      if (andPlay) play();
    },
    toggle,
  }));

  const seekFromPointer = (e: React.PointerEvent<HTMLDivElement>) => {
    const timeline = tlRef.current;
    if (!timeline) return;
    const r = e.currentTarget.getBoundingClientRect();
    const p = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width));
    render(p * timeline.duration);
  };

  const dur = tl?.duration ?? 0;
  const p = dur ? Math.min(1, now / dur) : 0;
  const realNow = tl ? virtualToReal(tl, now) : 0;

  return (
    <div className={s.player}>
      <div className={s.screen} aria-live="off">
        {error ? (
          <div className={s.err}>{error}</div>
        ) : (
          <>
            {!cast && (
              <div className={s.loading}>
                <Links label={t("common.loading")} />
              </div>
            )}
            <XTerm ref={xt} readOnly autoFit={false} label={t("player.aria")} options={{ cursorBlink: false, cursorStyle: "underline", scrollback: 10000 }} />
          </>
        )}
      </div>
      <div className={s.ctrl}>
        <button type="button" className={s.pbtn} onClick={toggle} aria-label={playing ? t("player.pause") : t("player.play")} disabled={!tl}>
          <Icon name={playing ? "pause" : "play"} />
        </button>
        <span className={s.time}>
          <b>{clock(realNow)}</b> / {clock(tl?.realDuration ?? 0)}
        </span>
        <div
          className={s.track}
          role="slider"
          tabIndex={0}
          aria-label={t("player.position")}
          aria-valuemin={0}
          aria-valuemax={Math.floor(tl?.realDuration ?? 0)}
          aria-valuenow={Math.floor(realNow)}
          aria-valuetext={clock(realNow)}
          onPointerDown={(e) => {
            if ((e.target as HTMLElement).closest("button")) return;
            e.currentTarget.setPointerCapture(e.pointerId);
            seekFromPointer(e);
          }}
          onPointerMove={(e) => e.buttons === 1 && e.currentTarget.hasPointerCapture(e.pointerId) && seekFromPointer(e)}
          onKeyDown={(e) => {
            if (!tl) return;
            if (e.key === "ArrowRight") render(Math.min(dur, now + 5));
            else if (e.key === "ArrowLeft") render(Math.max(0, now - 5));
            else if (e.key === "Home") render(0);
            else if (e.key === "End") render(dur);
            else if (e.key === " " || e.key === "k") {
              e.preventDefault();
              toggle();
              return;
            } else return;
            e.preventDefault();
          }}
        >
          <div className={s.rail}>
            <div className={s.fill} style={{ transform: `scaleX(${p})` }} />
          </div>
          <div className={s.head} style={{ left: `${p * 100}%` }} />
          {tl &&
            hits.map((h, i) => <span key={`h${i}`} className={s.hitMk} style={{ left: `${(realToVirtual(tl, h) / (dur || 1)) * 100}%` }} />)}
          {tl &&
            markers.map((m, k) => (
              <button
                key={k}
                ref={(el) => {
                  markerEls.current[k] = el;
                }}
                type="button"
                className={cx(s.mk, s[`c${m.tone % 7}`])}
                style={{ left: `${(realToVirtual(tl, m.t) / (dur || 1)) * 100}%` }}
                aria-label={`${m.label} · ${clock(m.t)}`}
                title={`${clock(m.t)} · ${m.label}`}
                onClick={() => render(realToVirtual(tl, m.t))}
              />
            ))}
        </div>
        <div className={s.speed} role="group" aria-label={t("player.speed")}>
          {SPEEDS.map((x) => (
            <button key={x} type="button" aria-pressed={speed === x} onClick={() => setSpeed(x)}>
              {x}×
            </button>
          ))}
        </div>
        <button type="button" className={s.tog} aria-pressed={skipIdle} onClick={() => setSkipIdle((v) => !v)} title={t("player.skipIdleHint", { s: idle })}>
          {t("player.skipIdle")}
        </button>
      </div>
    </div>
  );
});
