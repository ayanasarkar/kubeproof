import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type Finding } from "../api";
import { Badge, EmptyState, ErrorState, Loader } from "../components/ui";
import { useLoad } from "../components/useLoad";

// || not ??: an EKS token names its region but not its cluster, so name can be "".
export const title = (f: Finding) =>
  f.cluster?.name || f.owners[0]?.name || f.server ||
  (f.cluster ? `${f.cluster.provider} cluster in ${f.cluster.location}` : "Unidentified cluster");

const searchable = (f: Finding) =>
  [title(f), f.issuer, f.server, f.fingerprint, ...f.owners.map((o) => o.name)].join(" ").toLowerCase();

const field = "rounded-md border border-line bg-panel px-3 py-2 text-sm";
const columns = "grid gap-2 md:grid-cols-[2fr_1fr_1fr_1fr_1fr] md:items-center md:gap-4";

export default function Findings() {
  const { data, error, retry } = useLoad(api.list, "list");
  const [params] = useSearchParams(); // the landing page search lands here
  const [query, setQuery] = useState(params.get("q") ?? "");
  const [status, setStatus] = useState("all");

  const rows = data?.filter(
    (f) => (status === "all" || f.status === status) && searchable(f).includes(query.trim().toLowerCase()),
  );

  return (
    <>
      <h1 className="mb-6 text-2xl font-semibold">Findings</h1>
      {error ? <ErrorState message={error} onRetry={retry} /> : !data ? <Loader label="Loading findings" /> :
        data.length === 0 ? (
          <EmptyState title="No findings yet">
            <Link to="/analyze" className="underline">Analyze a credential</Link> and it will appear here.
          </EmptyState>
        ) : (
          <>
            <div className="mb-4 flex flex-col gap-2 sm:flex-row">
              <input type="search" aria-label="Search findings" placeholder="Search cluster, owner or fingerprint"
                value={query} onChange={(e) => setQuery(e.target.value)} className={`${field} sm:w-80`} />
              <select aria-label="Filter by status" value={status} onChange={(e) => setStatus(e.target.value)} className={field}>
                <option value="all">All statuses</option>
                <option value="possibly_live">Possibly live</option>
                <option value="expired">Expired</option>
                <option value="unknown">Unknown</option>
              </select>
            </div>
            {rows!.length === 0 ? <EmptyState title="Nothing matches">Clear the search or choose another status.</EmptyState> : (
              <div className="overflow-hidden rounded-none border border-line bg-panel">
                <div className={`${columns} hidden! border-b border-line px-4 py-2 text-sm text-muted md:grid!`}>
                  <span>Cluster or owner</span><span>Risk</span><span>Status</span><span>Signature</span><span>CA match</span>
                </div>
                <ul className="divide-y divide-line">
                  {rows!.map((f) => (
                    <li key={f.id}>
                      <Link to={`/findings/${f.id}`} className={`${columns} px-4 py-3 hover:bg-subtle`}>
                        <span className="min-w-0">
                          <span className="block truncate font-semibold">{title(f)}</span>
                          <span className="block truncate font-mono text-xs text-muted">{f.fingerprint.slice(0, 16)}</span>
                        </span>
                        <span><span className="mr-2 text-sm text-muted md:hidden">Risk</span><Badge value={f.risk} /></span>
                        <Badge value={f.status} />
                        <span><span className="mr-2 text-sm text-muted md:hidden">Signature</span><Badge value={f.signature} /></span>
                        <span><span className="mr-2 text-sm text-muted md:hidden">CA match</span><Badge value={f.ca_match} /></span>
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
