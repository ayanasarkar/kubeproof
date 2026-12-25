import { Link, useParams } from "react-router-dom";
import { api, type Finding } from "../api";
import { Badge, Card, ErrorState, Loader } from "../components/ui";
import { useLoad } from "../components/useLoad";
import { title } from "./Findings";
import ReportPanel from "./ReportPanel";

const date = (value: string | null) => (value ? new Date(value).toLocaleString() : "Not stated");

function checks(f: Finding) {
  return [
    { name: "Read offline", result: <span className="text-sm">{f.type === "sa_token" ? "Service account token" : "Kubeconfig"}</span> },
    { name: "Token signature against public keys", result: <Badge value={f.signature} /> },
    { name: "Server certificate against the CA", result: <Badge value={f.ca_match} /> },
    { name: "Owner guess", result: <span className="text-sm">{f.owners.length ? `${f.owners.length} found` : "No evidence"}</span> },
  ];
}

export default function FindingDetail() {
  const { id = "" } = useParams();
  const { data: f, error, retry } = useLoad(() => api.get(id), id);

  if (error) return <ErrorState message={error} onRetry={retry} />;
  if (!f) return <Loader label="Loading finding" />;

  const facts: [string, string][] = [
    ["Cluster", f.cluster ? `${f.cluster.provider} ${f.cluster.name} (${f.cluster.location})` : "Not identified"],
    ["Issuer", f.issuer ?? "None"],
    ["Server", f.server ?? "None"],
    ["Expires", date(f.expires_at)],
    ["Analyzed", date(f.created_at)],
    ["Fingerprint", f.fingerprint],
  ];

  return (
    <div className="space-y-4">
      <Link to="/findings" className="text-sm text-muted underline">All findings</Link>
      <div>
        <h1 className="mb-2 break-words text-2xl font-semibold">{title(f)}</h1>
        <Badge value={f.status} />
        {f.status === "possibly_live" && <p className="mt-1 text-sm text-muted">Revocation has not been checked.</p>}
      </div>
      <div className="grid gap-4 lg:grid-cols-[3fr_2fr]">
        <Card>
          <h2 className="mb-4 font-semibold">Facts</h2>
          <dl className="space-y-3">
            {facts.map(([name, value]) => (
              <div key={name} className="sm:grid sm:grid-cols-[110px_1fr] sm:gap-4">
                <dt className="text-sm text-muted">{name}</dt>
                <dd className="break-all font-mono text-sm">{value}</dd>
              </div>
            ))}
          </dl>
        </Card>
        <Card>
          <h2 className="mb-4 font-semibold">Checks</h2>
          <ol className="space-y-4 border-l border-line pl-4">
            {checks(f).map((c) => (
              <li key={c.name}><p className="text-sm text-muted">{c.name}</p>{c.result}</li>
            ))}
          </ol>
        </Card>
      </div>
      <Card>
        <h2 className="mb-4 font-semibold">Likely owner</h2>
        {f.owners.length === 0 ? <p className="text-sm text-muted">Unknown. There is not enough evidence to name an owner.</p> : (
          <ul className="space-y-4">
            {f.owners.map((o) => (
              <li key={o.name}>
                <p className="break-words font-semibold">{o.name} <span className="text-sm font-normal text-muted">{o.confidence} confidence</span></p>
                <ul className="mt-1 list-disc pl-5 text-sm text-muted">{o.evidence.map((e) => <li key={e}>{e}</li>)}</ul>
              </li>
            ))}
          </ul>
        )}
      </Card>
      <ReportPanel key={id} id={id} />
    </div>
  );
}
