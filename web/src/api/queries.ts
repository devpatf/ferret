import { infiniteQueryOptions, queryOptions } from "@tanstack/react-query";
import { api, asList, type Query } from "./client";
import type * as T from "./types";

const V = "/api/v1";
type L<X> = X[] | T.ListResponse<X>;

export const keys = {
  me: ["me"] as const,
  system: ["system"] as const,
};

export const q = {
  system: () => queryOptions({ queryKey: keys.system, queryFn: () => api.get<T.SystemInfo>(`${V}/system`), staleTime: 5 * 60_000 }),
  me: () => queryOptions({ queryKey: keys.me, queryFn: () => api.get<T.Me>(`${V}/me`, undefined, { reauth: false }), staleTime: 60_000, retry: false }),
  myTargets: () => queryOptions({ queryKey: ["my-targets"], queryFn: async () => asList(await api.get<L<T.MyTarget>>(`${V}/my/targets`)) }),
  myRequests: () => queryOptions({ queryKey: ["my-requests"], queryFn: async () => asList(await api.get<L<T.AccessRequest>>(`${V}/my/requests`)) }),
  inbox: (status = "pending") =>
    queryOptions({ queryKey: ["requests", status], queryFn: async () => asList(await api.get<L<T.AccessRequest>>(`${V}/requests`, { status })) }),
  grants: () => queryOptions({ queryKey: ["grants"], queryFn: async () => asList(await api.get<L<T.Grant>>(`${V}/grants`)) }),
  approval: (code: string) =>
    queryOptions({ queryKey: ["approval", code], queryFn: () => api.get<T.LoginApprovalView>(`${V}/approvals/${encodeURIComponent(code)}`), retry: false }),
  sessions: (f: Query) =>
    infiniteQueryOptions({
      queryKey: ["sessions", f],
      queryFn: ({ pageParam, signal }) => api.get<T.ListResponse<T.Session>>(`${V}/sessions`, { ...f, cursor: pageParam, limit: 50 }, { signal }),
      initialPageParam: "",
      getNextPageParam: (p) => p.next_cursor || undefined,
    }),
  liveSessions: () =>
    queryOptions({ queryKey: ["sessions", { active: true }], queryFn: async () => asList(await api.get<L<T.Session>>(`${V}/sessions`, { active: true, limit: 200 })), refetchInterval: 30_000 }),
  session: (id: string) => queryOptions({ queryKey: ["session", id], queryFn: () => api.get<T.SessionDetail>(`${V}/sessions/${id}`) }),
  recordingVerify: (id: string) =>
    queryOptions({ queryKey: ["session", id, "verify"], queryFn: () => api.get<T.RecordingVerify>(`${V}/sessions/${id}/recording/verify`), staleTime: Infinity, retry: false }),
  recordingSearch: (query: string) =>
    queryOptions({ queryKey: ["recording-search", query], queryFn: async () => asList(await api.get<L<T.SearchHit>>(`${V}/recordings/search`, { q: query })), enabled: query.length > 1 }),
  audit: (f: Query) =>
    infiniteQueryOptions({
      queryKey: ["audit", f],
      queryFn: ({ pageParam, signal }) => api.get<T.ListResponse<T.AuditEvent>>(`${V}/audit/events`, { ...f, cursor: pageParam, limit: 100 }, { signal }),
      initialPageParam: "",
      getNextPageParam: (p) => p.next_cursor || undefined,
    }),
  auditEvent: (seq: number) => queryOptions({ queryKey: ["audit-event", seq], queryFn: () => api.get<T.AuditEventDetail>(`${V}/audit/events/${seq}`), staleTime: Infinity }),
  integrity: () => queryOptions({ queryKey: ["integrity"], queryFn: () => api.get<T.IntegrityStatus>(`${V}/integrity`), refetchInterval: 60_000 }),
  checkpoints: () => queryOptions({ queryKey: ["checkpoints"], queryFn: async () => asList(await api.get<L<T.Checkpoint>>(`${V}/integrity/checkpoints`, { limit: 48 })) }),
  targets: () => queryOptions({ queryKey: ["targets"], queryFn: async () => asList(await api.get<L<T.Target>>(`${V}/targets`, { limit: 500 })) }),
  users: () => queryOptions({ queryKey: ["users"], queryFn: async () => asList(await api.get<L<T.User>>(`${V}/users`, { limit: 500 })) }),
  groups: () => queryOptions({ queryKey: ["groups"], queryFn: async () => asList(await api.get<L<T.Group>>(`${V}/groups`, { limit: 500 })) }),
  idps: () => queryOptions({ queryKey: ["idps"], queryFn: async () => asList(await api.get<L<T.IdentityProvider>>(`${V}/identity-providers`)) }),
  idpPreview: (id: string, user: string) =>
    queryOptions({
      queryKey: ["idp-preview", id, user],
      queryFn: () => api.get<T.ClaimPreview>(`${V}/identity-providers/${id}/preview`, { user }),
      enabled: !!user,
      retry: false,
    }),
  policies: () => queryOptions({ queryKey: ["policies"], queryFn: async () => asList(await api.get<L<T.Policy>>(`${V}/policies`, { limit: 500 })) }),
  tickets: () => queryOptions({ queryKey: ["tickets"], queryFn: async () => asList(await api.get<L<T.Ticket>>(`${V}/tickets`)) }),
  settings: () => queryOptions({ queryKey: ["settings"], queryFn: () => api.get<T.SettingsMap>(`${V}/settings`) }),
  dualControl: () => queryOptions({ queryKey: ["dual-control"], queryFn: async () => asList(await api.get<L<T.Proposal>>(`${V}/dual-control`)) }),
  ca: () => queryOptions({ queryKey: ["ca"], queryFn: () => api.get<T.CAKeys>(`${V}/ca`) }),
  sinks: () => queryOptions({ queryKey: ["sinks-config"], queryFn: async () => asList(await api.get<L<T.SinkConfig>>(`${V}/audit/sinks`)) }),
  keys: () => queryOptions({ queryKey: ["me", "keys"], queryFn: async () => asList(await api.get<L<T.SSHKey>>(`${V}/me/keys`)) }),
  mfa: () => queryOptions({ queryKey: ["me", "mfa"], queryFn: async () => asList(await api.get<L<T.MfaDevice>>(`${V}/me/mfa`)) }),
  tokens: () => queryOptions({ queryKey: ["me", "tokens"], queryFn: async () => asList(await api.get<L<T.ApiToken>>(`${V}/me/tokens`)) }),
};

export const V1 = V;
