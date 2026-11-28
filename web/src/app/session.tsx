import { createContext, useContext, type ReactNode } from "react";
import type { Me } from "../api/types";

export interface SessionCtx {
  me: Me;
  admin: boolean;
  auditor: boolean;
  /** admin or auditor: sees Oversight */
  staff: boolean;
  approver: boolean;
  sso: boolean;
  role: "admin" | "auditor" | "user";
}

export function flags(me: Me): SessionCtx {
  const roles = me.roles ?? [];
  const admin = roles.includes("admin");
  const auditor = roles.includes("auditor");
  return {
    me,
    admin,
    auditor,
    staff: admin || auditor,
    approver: !!me.approver || admin,
    sso: (me.user.source ?? "").startsWith("oidc:"),
    role: admin ? "admin" : auditor ? "auditor" : "user",
  };
}

const Ctx = createContext<SessionCtx | null>(null);
export function SessionProvider({ me, children }: { me: Me; children: ReactNode }) {
  return <Ctx.Provider value={flags(me)}>{children}</Ctx.Provider>;
}
export function useSession(): SessionCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error("useSession outside SessionProvider");
  return c;
}
export function useOptionalSession(): SessionCtx | null {
  return useContext(Ctx);
}
