import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type Finding } from "../api";
import { Badge, EmptyState, ErrorState, Loader, duration } from "../components/ui";
import { useLoad } from "../components/useLoad";

// || not ??: an EKS token names its region but not its cluster, so name can be "".
export const title = (f: Finding) =>
  f.cluster?.name || f.owners[0]?.name || f.server ||
  (f.cluster ? `${f.cluster.provider} cluster in ${f.cluster.location}` : "Unidentified cluster");

const searchable = (f: Finding) =>
  [title(f), f.issuer, f.server, f.fingerprint, ...f.owners.map((o) => o.name)].join(" ").toLowerCase();

const field = "rounded-md border border-line bg-panel px-3 py-2 text-sm";
const columns = "grid gap-2 md:grid-cols-[2fr_1.3fr_1fr_1fr_1fr] md:items-center md:gap-4";
const ALIVE = ["live", "live_unrevocable", "possibly_live", "defanged"];

function Numbers() {
  const { data } = useLoad(api.metrics, "metrics");
  if (!data || data.total === 0) return null;
  const items: [string, string, string][] = [
    ["Still alive", String(data.alive), "Proven real or confirmed working, and not yet killed."],
    ["Proven dead", String(data.killed), "Killed after KubeProof found them, with a signed certificate each."],
    ["Median time to dead", data.median_time_to_dead_seconds === null ? "-" : duration(data.median_time_to_dead_seconds),
      "From the moment KubeProof found a leak to proof that it no longer works."],
  ];
  return (
    <dl className="mb-6 grid gap-4 sm:grid-cols-3">
      {items.map(([name, value, note]) => (
        <div key={name} className="border-2 border-line bg-panel p-4">
          <dt className="text-sm text-muted">{name}</dt>
          <dd className="mt-1 font-pixel text-2xl">{value}</dd>
          <dd className="mt-1 text-xs text-muted">{note}</dd>
        </div>
      ))}
    </dl>
  );
}

export default function Findings() {
  const { data, error, retry } = useLoad(api.list, "list");
  const [params] = useSearchParams(); // the landing page search lands here
  const [query, setQuery] = useState(params.get("q") ?? "");
  const [alive, setAlive] = useState("all");

  const rows = data?.filter(
    (f) => (alive === "all" || (alive === "alive" ? ALIVE.includes(f.liveness) : f.liveness === alive)) &&
      searchable(f).includes(query.trim().toLowerCase()),
  );

  return (
    <>
      <h1 className="mb-6 text-2xl font-semibold">Findings</h1>
      <Numbers />
      {error ? <ErrorState message={error} onRetry={retry} /> : !data ? <Loader label="Loading findings" /> :
        data.length === 0 ? (
          <EmptyState title="No findings yet">
            <Link to="/analyze" className="underline">Analyze a credential</Link>, or run the scanner with a key from{" "}
            <Link to="/settings" className="underline">Settings</Link>, and it will appear here.
          </EmptyState>
        ) : (
          <>
            <div className="mb-4 flex flex-col gap-2 sm:flex-row">
              <input type="search" aria-label="Search findings" placeholder="Search cluster, owner or fingerprint"
                value={query} onChange={(e) => setQuery(e.target.value)} className={`${field} sm:w-80`} />
              <select aria-label="Filter by whether it is alive" value={alive} onChange={(e) => setAlive(e.target.value)} className={field}>
                <option value="all">All findings</option>
                <option value="alive">Still alive</option>
                <option value="live_unrevocable">Live, can't be revoked</option>
                <option value="possibly_live">Possibly live</option>
                <option value="dead">Dead</option>
                <option value="unknown">Unknown</option>
              </select>
            </div>
            {rows!.length === 0 ? <EmptyState title="Nothing matches">Clear the search or choose another filter.</EmptyState> : (
              <div className="overflow-hidden rounded-none border border-line bg-panel">
                <div className={`${columns} hidden! border-b border-line px-4 py-2 text-sm text-muted md:grid!`}>
                  <span>Cluster or owner</span><span>Alive?</span><span>Risk</span><span>Signature</span><span>Found</span>
                </div>
                <ul className="divide-y divide-line">
                  {rows!.map((f) => (
                    <li key={f.id}>
                      <Link to={`/findings/${f.id}`} className={`${columns} px-4 py-3 hover:bg-subtle`}>
                        <span className="min-w-0">
                          <span className="block truncate font-semibold">{title(f)}</span>
                          <span className="block truncate font-mono text-xs text-muted">
                            {f.access === "owner" ? "sent to you · " : ""}{f.fingerprint.slice(0, 16)}
                          </span>
                        </span>
                        <Badge value={f.liveness} />
                        <span><span className="mr-2 text-sm text-muted md:hidden">Risk</span><Badge value={f.risk} /></span>
                        <span><span className="mr-2 text-sm text-muted md:hidden">Signature</span><Badge value={f.signature} /></span>
                        <span className="text-sm text-muted">{new Date(f.created_at).toLocaleDateString()}</span>
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </>
        )}
    </>
  );
}
