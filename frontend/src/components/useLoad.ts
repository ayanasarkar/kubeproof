import { useCallback, useEffect, useState } from "react";

/** Load data and keep track of loading, error and retry. */
export function useLoad<T>(load: () => Promise<T>, key: string) {
  const [state, setState] = useState<{ key: string; data?: T; error?: string }>({ key });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let current = true; // ignore answers that arrive after leaving the page
    setState({ key });
    load().then(
      (data) => current && setState({ key, data }),
      (error: Error) => current && setState({ key, error: error.message }),
    );
    return () => { current = false; };
  }, [key, attempt]); // eslint-disable-line react-hooks/exhaustive-deps

  const retry = useCallback(() => setAttempt((n) => n + 1), []);
  return state.key === key ? { ...state, retry } : { key, data: undefined, error: undefined, retry };
}
