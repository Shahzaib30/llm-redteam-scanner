"use client";

import { useEffect, useState } from "react";

type State<T> = { data: T | null; error: string | null };

/** Loads once, then again every few seconds while keepGoing(data) is true. */
export function usePoll<T>(load: () => Promise<T>, keepGoing: (data: T) => boolean, key: string): State<T> {
  const [state, setState] = useState<State<T>>({ data: null, error: null });

  useEffect(() => {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;

    async function tick() {
      try {
        const data = await load();
        if (stopped) return;
        setState({ data, error: null });
        if (keepGoing(data)) timer = setTimeout(tick, 2000);
      } catch (problem) {
        if (stopped) return;
        setState((previous) => ({ data: previous.data, error: (problem as Error).message }));
        timer = setTimeout(tick, 5000);
      }
    }

    tick();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
    // load and keepGoing are recreated each render; key says when the subject really changed.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  return state;
}
