import { Badge } from "./chips";
import type { ReactNode } from "react";

/** Three states with their own shape: sealed (seal + brass), verified (link + green), broken (open link + red). */
export function IntegrityBadge({ state, children }: { state: "sealed" | "verified" | "broken" | "pending" | "unknown"; children: ReactNode }) {
  if (state === "sealed") return <Badge tone="seal" icon="seal">{children}</Badge>;
  if (state === "verified") return <Badge tone="ok" icon="link">{children}</Badge>;
  if (state === "broken") return <Badge tone="err" icon="broken">{children}</Badge>;
  if (state === "pending") return <Badge tone="warn" icon="clock">{children}</Badge>;
  return <Badge icon="dash">{children}</Badge>;
}
