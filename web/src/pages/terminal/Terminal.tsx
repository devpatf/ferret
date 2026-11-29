import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import s from "./terminal.module.css";
import { usePageTitle } from "../../app/title";
import { useSession } from "../../app/session";
import { wsUrl } from "../../api/client";
import { q } from "../../api/queries";
import { useT } from "../../i18n";
import { Button, ButtonLink, Card, Empty, Icon, PageHeader, Rec, SkeletonRows, Tags, cx } from "../../ui";
import { XTerm, type XTermHandle } from "../../term/XTerm";
import { clock } from "../../lib/fmt";
import { useNow } from "../../lib/hooks";

type ConnState = "connecting" | "open" | "closed";

export default function TerminalPage() {
  const t = useT();
  const [params] = useSearchParams();
  const target = params.get("target") ?? "";
  const login = params.get("login") ?? "";
  usePageTitle(t("terminal.title"), target ? `${login}@${target}` : undefined);
  if (!target || !login) return <Picker />;
  return <Session key={`${login}@${target}`} target={target} login={login} />;
}

function Picker() {
  const t = useT();
  const targets = useQuery(q.myTargets());
  const nav = useNavigate();
  const allowed = (targets.data ?? []).filter((x) => x.access !== "approval" || x.grant_until);
  return (
    <>
      <PageHeader title={t("terminal.title")} description={t("terminal.pickLead")} actions={<ButtonLink to="/targets">{t("terminal.back")}</ButtonLink>} />
      {targets.isPending ? (
        <SkeletonRows rows={4} h={52} />
      ) : allowed.length === 0 ? (
        <Card>
          <Empty title={t("targets.emptyTitle")} command="ferret login">
            {t("targets.emptyBody")}
          </Empty>
        </Card>
      ) : (
        <div className={s.picker}>
          {allowed.map((mt) => (
            <Card key={mt.target.id} className={s.pickRow}>
              <Icon name="server" className="muted" />
              <b>{mt.target.name}</b>
              <span className="grow">
                <Tags tags={mt.target.tags} />
              </span>
              {mt.logins.slice(0, 3).map((l) => (
                <Button key={l} size="sm" icon="term" onClick={() => nav(`/terminal?target=${encodeURIComponent(mt.target.name)}&login=${encodeURIComponent(l)}`)}>
                  {l}
                </Button>
              ))}
            </Card>
          ))}
        </div>
      )}
    </>
  );
}

function Session({ target, login }: { target: string; login: string }) {
  const t = useT();
  const { staff } = useSession();
  const xt = useRef<XTermHandle>(null);
  const ws = useRef<WebSocket | null>(null);
  const wrap = useRef<HTMLDivElement>(null);
  const [state, setState] = useState<ConnState>("connecting");
  const [sessionId, setSessionId] = useState("");
  const [exit, setExit] = useState<string | null>(null);
  const [startedAt, setStartedAt] = useState(0);
  const [attempt, setAttempt] = useState(0);
  const now = useNow();
  const targets = useQuery(q.myTargets());
  const mt = targets.data?.find((x) => x.target.name === target);

  const connect = useCallback(() => {
    const size = xt.current?.fit() ?? { cols: 120, rows: 32 };
    setState("connecting");
    setExit(null);
    xt.current?.reset();
    const sock = new WebSocket(wsUrl("/api/v1/terminal", { target, login, cols: size.cols, rows: size.rows }));
    sock.binaryType = "arraybuffer";
    ws.current = sock;
    sock.onopen = () => {
      setState("open");
      setStartedAt(Date.now());
      xt.current?.focus();
    };
    sock.onmessage = (ev) => {
      if (typeof ev.data === "string") {
        try {
          const m = JSON.parse(ev.data) as { type: string; id?: string; reason?: string };
          if (m.type === "session" && m.id) setSessionId(m.id);
          else if (m.type === "exit") setExit(m.reason || "exit");
        } catch {
          xt.current?.write(ev.data);
        }
      } else xt.current?.write(new Uint8Array(ev.data as ArrayBuffer));
    };
    sock.onclose = (ev) => {
      setState("closed");
      setExit((e) => e ?? (ev.reason || (ev.code === 1000 ? "closed" : t("terminal.lost"))));
    };
  }, [target, login, t]);

  useEffect(() => {
    connect();
    return () => {
      ws.current?.close(1000);
      ws.current = null;
    };
  }, [connect, attempt]);

  const enc = useRef(new TextEncoder());
  const onData = (d: string) => {
    if (ws.current?.readyState === WebSocket.OPEN) ws.current.send(enc.current.encode(d));
  };
  const onResize = (cols: number, rows: number) => {
    if (ws.current?.readyState === WebSocket.OPEN) ws.current.send(JSON.stringify({ type: "resize", cols, rows }));
  };

  const end = () => {
    // the close event's code/reason come from the server's reply and are not reliable for a client close
    setExit((e) => e ?? t("terminal.endedByUser"));
    ws.current?.close(1000, "user");
  };

  const fullscreen = () => {
    if (document.fullscreenElement) void document.exitFullscreen();
    else void wrap.current?.requestFullscreen?.().then(() => setTimeout(() => xt.current?.fit(), 50));
  };

  const id = `${login}@${target}`;
  return (
    <>
      <PageHeader title={<span className="mono" style={{ fontWeight: 500 }}>{id}</span>} description={t("terminal.lead")} actions={<ButtonLink to="/targets">{t("terminal.back")}</ButtonLink>} />
      <div className={s.wt} ref={wrap}>
        <div className={s.bar}>
          {state === "open" ? <Rec /> : <span className={cx(s.pill, state === "closed" && s.err)}>{t(`terminal.state.${state}`)}</span>}
          <code>{id}</code>
          <span className={s.sp} />
          {mt?.policy && (
            <span className={cx(s.pill, s.hideSm)}>
              <Icon name="rules" />
              {mt.policy}
            </span>
          )}
          {sessionId && (
            <span className={cx(s.pill, s.hideSm)}>
              <Icon name="rec" />
              <code>{sessionId}</code>
            </span>
          )}
          {state === "open" && startedAt > 0 && (
            <span className={s.pill}>
              <Icon name="clock" />
              <span className="num">{clock((now - startedAt) / 1000)}</span>
            </span>
          )}
          <Button size="sm" iconOnly icon="layers" aria-label={t("terminal.fullscreen")} title={t("terminal.fullscreen")} onClick={fullscreen} />
          <Button size="sm" icon="stop" onClick={end} disabled={state !== "open"}>
            {t("terminal.end")}
          </Button>
        </div>
        <XTerm ref={xt} className={s.screen} onData={onData} onResize={onResize} label={t("terminal.aria", { id })} />
        {state === "closed" && exit !== null && (
          <div className={s.overlay}>
            <div className={s.overlayCard} role="status">
              <h2>{t("terminal.endedTitle")}</h2>
              <p>{t("terminal.endedBody", { reason: exit })}</p>
              <div className="row">
                <Button variant="primary" icon="refresh" onClick={() => setAttempt((a) => a + 1)}>
                  {t("terminal.reconnect")}
                </Button>
                <ButtonLink to="/targets">{t("terminal.back")}</ButtonLink>
                {staff && sessionId && <Link to={`/sessions/${sessionId}`}>{t("terminal.openRecording")}</Link>}
              </div>
            </div>
          </div>
        )}
      </div>
    </>
  );
}
