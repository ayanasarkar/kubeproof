import type { ButtonHTMLAttributes, ReactNode } from "react";

export function Button({ variant = "primary", className = "", ...props }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "secondary" }) {
  const look = variant === "primary"
    ? "px px-press bg-accent text-on-accent [--edge:var(--color-accent)]"
    : "px px-press bg-panel text-ink";
  return <button type="button" className={`m-[3px] px-4 py-2 font-pixel text-sm disabled:opacity-50 ${look} ${className}`} {...props} />;
}

export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <section className={`border-2 border-line bg-panel p-4 sm:p-6 ${className}`}>{children}</section>;
}

const LABELS: Record<string, [string, string]> = {
  dead: ["Dead", "bg-ok"],
  defanged: ["Defanged", "bg-ok"],
  live: ["Live", "bg-bad"],
  live_unrevocable: ["Live, can't be revoked", "bg-bad"],
  possibly_live: ["Possibly live", "bg-accent"],
  invalid: ["Never worked", "bg-muted"],
  no_secret: ["Nothing to kill", "bg-muted"],
  expired: ["Expired", "bg-muted"],
  unknown: ["Unknown", "bg-muted"],
  verified: ["Verified", "bg-ok"],
  matched: ["Matched", "bg-ok"],
  failed: ["Failed", "bg-bad"],
  no_match: ["No match", "bg-bad"],
  not_checked: ["Not checked", "bg-muted"],
  critical: ["Critical", "bg-bad"],
  high: ["High", "bg-accent"],
  medium: ["Medium", "bg-muted"],
  low: ["Low", "bg-ok"],
  open: ["Open", "bg-accent"],
  reported: ["Reported", "bg-muted"],
  rotated: ["Rotated", "bg-ok"],
};

export function Badge({ value }: { value: string }) {
  const [label, dot] = LABELS[value] ?? [value, "bg-muted"];
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap text-sm">
      <span className={`size-2 ${dot}`} aria-hidden="true" />
      {label}
    </span>
  );
}

/** How long, in words: 45 seconds, 12 minutes, 3 hours, 2 days. */
export function duration(seconds: number) {
  if (seconds < 120) return `${seconds} seconds`;
  if (seconds < 7200) return `${Math.round(seconds / 60)} minutes`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)} hours`;
  return `${Math.round(seconds / 86400)} days`;
}

export function Loader({ label }: { label: string }) {
  return (
    <div role="status" className="space-y-3">
      <p className="text-sm text-muted">{label}</p>
      {[0, 1, 2].map((i) => <div key={i} className="h-12 rounded-md bg-panel motion-safe:animate-pulse" />)}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <Card>
      <h2 className="font-semibold">{title}</h2>
      {children && <div className="mt-2 text-sm text-muted">{children}</div>}
    </Card>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <Card className="border-bad!">
      <p role="alert" className="mb-4 text-sm">{message}</p>
      <Button variant="secondary" onClick={onRetry}>Try again</Button>
    </Card>
  );
}
