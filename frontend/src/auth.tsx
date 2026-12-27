import { type ReactNode } from "react";
import { useLocation } from "react-router-dom";
import { Card, ErrorState, Loader } from "./components/ui";
import { useLoad } from "./components/useLoad";

// Sign-in is off unless VITE_AUTH=true. Django and SSOJet do the real work.
export const AUTH_ON = import.meta.env.VITE_AUTH === "true";

type Session = { enabled: boolean; user: string | null };

async function loadSession(): Promise<Session> {
  if (!AUTH_ON) return { enabled: false, user: null };
  const response = await fetch("/auth/session").catch(() => null);
  const body = response?.ok ? await response.json().catch(() => null) : null;
  if (!body) throw new Error("Cannot check your sign-in. Is the backend running?");
  return body;
}

export const useSession = () => useLoad(loadSession, "session");

/** Shows the page only when sign-in is off or someone is signed in. */
export function Gate({ session, children }: { session: ReturnType<typeof useSession>; children: ReactNode }) {
  const { pathname } = useLocation();
  if (!AUTH_ON) return children;
  if (session.error) return <ErrorState message={session.error} onRetry={session.retry} />;
  if (!session.data) return <Loader label="Checking your sign-in" />;
  if (!session.data.enabled || session.data.user) return children;
  return (
    <Card>
      <h1 className="mb-2 font-pixel text-xl">Sign in to see findings</h1>
      <p className="mb-4 text-sm text-muted">Findings can name real people and clusters, so they are not public.</p>
      <a href={`/auth/login?returnTo=${encodeURIComponent(pathname)}`}
        className="px px-press m-[3px] inline-block bg-accent px-4 py-2 font-pixel text-sm text-on-accent [--edge:var(--color-accent)]">
        Sign in
      </a>
      <p className="mt-3 text-sm text-muted">Sign-in by SSOJet</p>
    </Card>
  );
}

export function SignOut({ user }: { user: string }) {
  return (
    <form method="post" action="/auth/logout" className="flex min-w-0 items-center gap-3">
      <span className="max-w-[180px] truncate">{user}</span>
      <button type="submit" className="cursor-pointer whitespace-nowrap underline">Sign out</button>
    </form>
  );
}
