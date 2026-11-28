import { lazy, Suspense, useEffect, type ReactNode } from "react";
import { createBrowserRouter, Navigate, Outlet, useLocation, useRouteError } from "react-router";
import { RouterProvider } from "react-router/dom";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { I18nProvider, useT } from "../i18n";
import { isApiError, onUnauthorized, setCsrfToken } from "../api/client";
import { q } from "../api/queries";
import { SessionProvider, useSession } from "./session";
import { TitleProvider } from "./title";
import { Shell } from "./Shell";
import { ApiHandlers } from "./Reauth";
import { ButtonLink, Empty, Skeleton, SkeletonRows, ToastHost } from "../ui";
import s from "./shell.module.css";

const Login = lazy(() => import("../pages/login/Login"));
const Setup = lazy(() => import("../pages/login/Setup"));
const Enroll = lazy(() => import("../pages/login/Enroll"));
const Confirm = lazy(() => import("../pages/confirm/Confirm"));
const CliLogin = lazy(() => import("../pages/cli/CliLogin"));
const MyTargets = lazy(() => import("../pages/targets/MyTargets"));
const Terminal = lazy(() => import("../pages/terminal/Terminal"));
const Requests = lazy(() => import("../pages/requests/Requests"));
const Sessions = lazy(() => import("../pages/sessions/Sessions"));
const SessionDetail = lazy(() => import("../pages/sessions/SessionDetail"));
const Audit = lazy(() => import("../pages/audit/Audit"));
const Integrity = lazy(() => import("../pages/integrity/Integrity"));
const CfgTargets = lazy(() => import("../pages/config/Targets"));
const CfgUsers = lazy(() => import("../pages/config/Users"));
const CfgGroups = lazy(() => import("../pages/config/Groups"));
const CfgIdp = lazy(() => import("../pages/config/Idp"));
const CfgPolicies = lazy(() => import("../pages/config/Policies"));
const CfgTickets = lazy(() => import("../pages/config/Tickets"));
const Settings = lazy(() => import("../pages/settings/Settings"));
const Profile = lazy(() => import("../pages/profile/Profile"));

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      refetchOnWindowFocus: false,
      retry: (n, e) => !(isApiError(e) && ["unauthorized", "forbidden", "not_found", "reauth_required"].includes(e.code)) && n < 2,
    },
    mutations: { retry: false },
  },
});

function PageFallback() {
  return (
    <div className="stack" aria-busy="true">
      <Skeleton w={220} h={28} />
      <Skeleton w="60%" h={14} />
      <div style={{ height: 12 }} />
      <SkeletonRows rows={6} h={56} />
    </div>
  );
}

function ShellSkeleton() {
  return (
    <div className={s.app} aria-busy="true">
      <aside className={s.side}>
        <Skeleton w={110} h={26} />
        <SkeletonRows rows={8} h={30} />
      </aside>
      <div className={s.main}>
        <div className={s.top} />
        <div className={s.page}>
          <PageFallback />
        </div>
      </div>
    </div>
  );
}

function returnTo(loc: { pathname: string; search: string }) {
  return encodeURIComponent(loc.pathname + loc.search);
}

/** Loads /me; unauthenticated users go to /login?return_to=…, enrollment sessions to the MFA enrollment. */
function RequireAuth({ children, fallback }: { children: ReactNode; fallback?: ReactNode }) {
  const loc = useLocation();
  const me = useQuery(q.me());
  useEffect(() => {
    if (me.data?.csrf_token) setCsrfToken(me.data.csrf_token);
  }, [me.data?.csrf_token]);
  if (me.isPending) return <>{fallback ?? <ShellSkeleton />}</>;
  if (me.isError) {
    if (isApiError(me.error, "unauthorized") || isApiError(me.error, "forbidden")) return <Navigate to={`/login?return_to=${returnTo(loc)}`} replace />;
    return <ErrorScreen error={me.error} />;
  }
  setCsrfToken(me.data.csrf_token);
  // restricted session: a local admin without a second factor may only enroll one
  if (me.data.mfa_enrollment_required)
    return (
      <Suspense fallback={null}>
        <Enroll me={me.data} />
      </Suspense>
    );
  return <SessionProvider me={me.data}>{children}</SessionProvider>;
}

function RequireRole({ roles }: { roles: ("admin" | "auditor" | "staff")[] }) {
  const sess = useSession();
  const ok = roles.some((r) => (r === "staff" ? sess.staff : r === "admin" ? sess.admin : sess.auditor));
  return ok ? <Outlet /> : <Forbidden />;
}

function Forbidden() {
  const t = useT();
  return (
    <Empty title={t("err.forbiddenTitle")} icon="lock" action={<ButtonLink to="/targets">{t("nav.targets")}</ButtonLink>}>
      {t("err.forbiddenBody")}
    </Empty>
  );
}

function NotFound() {
  const t = useT();
  return (
    <Empty title={t("err.notFoundTitle")} action={<ButtonLink to="/targets">{t("nav.targets")}</ButtonLink>}>
      {t("err.notFoundBody")}
    </Empty>
  );
}

function ErrorScreen({ error }: { error: unknown }) {
  const t = useT();
  return (
    <div style={{ padding: 32 }}>
      <Empty title={t("common.error")} icon="broken" action={<ButtonLink to="/targets" reloadDocument>{t("common.retry")}</ButtonLink>}>
        {error instanceof Error ? error.message : String(error)}
      </Empty>
    </div>
  );
}

function RouteError() {
  const e = useRouteError();
  return <ErrorScreen error={e} />;
}

function Root() {
  useEffect(
    () =>
      onUnauthorized(() => {
        const p = location.pathname;
        if (!p.startsWith("/login") && !p.startsWith("/setup")) {
          queryClient.removeQueries({ queryKey: ["me"] });
          location.assign(`/login?return_to=${encodeURIComponent(p + location.search)}&expired=1`);
        }
      }),
    [],
  );
  return (
    <>
      <Suspense fallback={null}>
        <Outlet />
      </Suspense>
      <ToastHost />
    </>
  );
}

function Authed() {
  return (
    <RequireAuth>
      <TitleProvider>
        <ApiHandlers />
        <Shell />
      </TitleProvider>
    </RequireAuth>
  );
}

function Standalone({ children, auth }: { children: ReactNode; auth?: boolean }) {
  const body = <Suspense fallback={null}>{children}</Suspense>;
  if (!auth) return body;
  return (
    <RequireAuth fallback={null}>
      <ApiHandlers />
      {body}
    </RequireAuth>
  );
}

const page = (el: ReactNode) => <Suspense fallback={<PageFallback />}>{el}</Suspense>;

const router = createBrowserRouter([
  {
    element: <Root />,
    errorElement: <RouteError />,
    children: [
      { path: "/login", element: <Standalone><Login /></Standalone> },
      { path: "/setup", element: <Standalone><Setup /></Standalone> },
      { path: "/a/:code", element: <Standalone auth><Confirm /></Standalone> },
      { path: "/cli/login", element: <Standalone auth><CliLogin /></Standalone> },
      {
        element: <Authed />,
        children: [
          { index: true, element: <Navigate to="/targets" replace /> },
          { path: "/targets", element: page(<MyTargets />) },
          { path: "/terminal", element: page(<Terminal />) },
          { path: "/requests", element: page(<Requests />) },
          { path: "/profile", element: page(<Profile />) },
          {
            element: <RequireRole roles={["staff"]} />,
            children: [
              { path: "/sessions", element: page(<Sessions />) },
              { path: "/sessions/:id", element: page(<SessionDetail />) },
              { path: "/integrity", element: page(<Integrity />) },
              { path: "/settings", element: page(<Settings />) },
            ],
          },
          {
            // the audit log is the auditors' (GET /audit/events is auditor-only; admins see integrity status)
            element: <RequireRole roles={["auditor"]} />,
            children: [
              { path: "/audit", element: page(<Audit />) },
              { path: "/audit/:seq", element: page(<Audit />) },
            ],
          },
          {
            element: <RequireRole roles={["admin"]} />,
            children: [
              { path: "/config", element: <Navigate to="/config/targets" replace /> },
              { path: "/config/targets", element: page(<CfgTargets />) },
              { path: "/config/users", element: page(<CfgUsers />) },
              { path: "/config/groups", element: page(<CfgGroups />) },
              { path: "/config/idp", element: page(<CfgIdp />) },
              { path: "/config/policies", element: page(<CfgPolicies />) },
              { path: "/config/tickets", element: page(<CfgTickets />) },
            ],
          },
          { path: "*", element: <NotFound /> },
        ],
      },
    ],
  },
]);

export function App() {
  return (
    <I18nProvider>
      <QueryClientProvider client={queryClient}>
        <RouterProvider router={router} />
      </QueryClientProvider>
    </I18nProvider>
  );
}
