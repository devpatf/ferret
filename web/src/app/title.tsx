import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

interface TitleCtx {
  title: string;
  sub?: string;
  set: (t: string, sub?: string) => void;
}
const Ctx = createContext<TitleCtx>({ title: "", set: () => {} });

export function TitleProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<{ title: string; sub?: string }>({ title: "" });
  return <Ctx.Provider value={{ ...state, set: (title, sub) => setState({ title, sub }) }}>{children}</Ctx.Provider>;
}

/** Sets the top-bar crumb and the document title. */
export function usePageTitle(title: string, sub?: string) {
  const { set } = useContext(Ctx);
  useEffect(() => {
    set(title, sub);
    document.title = `${sub ? `${title} / ${sub}` : title} · Ferret`;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [title, sub]);
}

export function useTitle() {
  return useContext(Ctx);
}
