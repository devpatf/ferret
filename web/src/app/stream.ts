// Server-sent events from GET /api/v1/events: invalidates TanStack Query caches and fans out to page listeners.
// Every event's data is the audit event (internal/audit Event) that triggered it.
import { useEffect, useState } from "react";
import type { QueryClient } from "@tanstack/react-query";
import type { AuditEvent } from "../api/types";

export type StreamName = "session.started" | "session.ended" | "request.created" | "request.decided" | "integrity" | "audit";
type Listener = (name: StreamName, data: unknown) => void;
const listeners = new Set<Listener>();
export type StreamState = "connecting" | "open" | "closed";
let state: StreamState = "closed";
const stateListeners = new Set<(s: StreamState) => void>();

function setState(s: StreamState) {
  state = s;
  stateListeners.forEach((l) => l(s));
}

export function onStream(l: Listener) {
  listeners.add(l);
  return () => {
    listeners.delete(l);
  };
}

export function useStreamState(): StreamState {
  const [s, set] = useState(state);
  useEffect(() => {
    stateListeners.add(set);
    return () => {
      stateListeners.delete(set);
    };
  }, []);
  return s;
}

/** Emit locally (mock/testing and optimistic updates). */
export function emitStream(name: StreamName, data: unknown) {
  listeners.forEach((l) => l(name, data));
}

const NAMES: StreamName[] = ["session.started", "session.ended", "request.created", "request.decided", "integrity", "audit"];

export function connectStream(qc: QueryClient): () => void {
  if (typeof EventSource === "undefined") return () => {};
  let es: EventSource | null = null;
  let retry = 1000;
  let timer: number | undefined;
  let closed = false;
  const open = () => {
    if (closed) return;
    setState("connecting");
    es = new EventSource("/api/v1/events", { withCredentials: true });
    es.onopen = () => {
      retry = 1000;
      setState("open");
    };
    es.onerror = () => {
      setState("closed");
      es?.close();
      if (!closed) timer = window.setTimeout(open, (retry = Math.min(retry * 2, 30_000)));
    };
    for (const name of NAMES) {
      es.addEventListener(name, (ev) => {
        let data: unknown = null;
        try {
          data = JSON.parse((ev as MessageEvent<string>).data);
        } catch {
          data = (ev as MessageEvent<string>).data;
        }
        handle(qc, name, data);
        listeners.forEach((l) => l(name, data));
      });
    }
  };
  // A page kept in the back/forward cache would otherwise hold its stream open: browsers allow only
  // six HTTP/1.1 connections per host, so a few reloads would starve every other request.
  const onHide = () => {
    clearTimeout(timer);
    es?.close();
    es = null;
    setState("closed");
  };
  const onShow = (e: PageTransitionEvent) => {
    if (e.persisted && !closed && !es) open();
  };
  window.addEventListener("pagehide", onHide);
  window.addEventListener("pageshow", onShow);
  open();
  return () => {
    closed = true;
    window.removeEventListener("pagehide", onHide);
    window.removeEventListener("pageshow", onShow);
    clearTimeout(timer);
    es?.close();
    setState("closed");
  };
}

function handle(qc: QueryClient, name: StreamName, data: unknown) {
  switch (name) {
    case "session.started":
    case "session.ended":
      void qc.invalidateQueries({ queryKey: ["sessions"] });
      if (data && typeof data === "object" && typeof (data as AuditEvent).session === "string") void qc.invalidateQueries({ queryKey: ["session", (data as AuditEvent).session] });
      break;
    case "request.created":
    case "request.decided":
      void qc.invalidateQueries({ queryKey: ["requests"] });
      void qc.invalidateQueries({ queryKey: ["my-requests"] });
      void qc.invalidateQueries({ queryKey: ["my-targets"] });
      void qc.invalidateQueries({ queryKey: ["grants"] });
      break;
    case "integrity":
      void qc.invalidateQueries({ queryKey: ["integrity"] });
      void qc.invalidateQueries({ queryKey: ["checkpoints"] });
      break;
    case "audit": {
      const e = data as AuditEvent | null;
      if (e && typeof e.seq === "number") {
        qc.setQueryData(["integrity"], (old: unknown) => {
          if (!old || typeof old !== "object") return old;
          const o = old as { head: { seq: number }; events_total: number };
          if (e.seq <= o.head.seq) return old;
          return { ...o, head: { seq: e.seq, hash: e.hash, ts: e.ts }, events_total: o.events_total + 1 };
        });
        if (e.type === "audit.checkpoint") void qc.invalidateQueries({ queryKey: ["checkpoints"] });
      }
      break;
    }
  }
}
