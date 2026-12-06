// The page's line in the top island (design B: the island changes with the
// page). A page reports one short fact from the data it already reads. The
// fact is kept with the page that reported it, so a page still on screen
// while the next one loads can never label the next page with its numbers.
import { createContext, useContext, useEffect, useRef } from "react";
import { useRouter } from "./state";

export type IslandFact = { page: string; fact: string };

/** The stored fact after `page` reports `fact` (null clears only that page's own fact). */
export function nextIslandFact(cur: IslandFact | null, page: string, fact: string | null): IslandFact | null {
  if (fact !== null) return { page, fact };
  return cur && cur.page === page ? null : cur;
}

/** The fact the island shows on `page`: only that page's own. */
export function islandFactFor(cur: IslandFact | null, page: string): string | null {
  return cur && cur.page === page ? cur.fact : null;
}

export const IslandFactContext = createContext<(page: string, fact: string | null) => void>(() => {});

/** Put `fact` in the island while this page is shown (null: nothing to say yet). */
export function useIslandFact(fact: string | null | undefined) {
  const set = useContext(IslandFactContext);
  const { route } = useRouter();
  // The page this component was mounted on (it does not follow later navigation).
  const page = useRef(route.page).current;
  useEffect(() => {
    set(page, fact ?? null);
  }, [set, page, fact]);
  useEffect(() => () => set(page, null), [set, page]);
}
