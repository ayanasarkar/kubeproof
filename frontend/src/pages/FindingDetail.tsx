import { Link, useParams } from "react-router-dom";
import { useState } from "react";
import { api, type Finding, type Resolution } from "../api";
import { Badge, Card, ErrorState, Loader } from "../components/ui";
import { useLoad } from "../components/useLoad";
import { title } from "./Findings";
import ReportPanel from "./ReportPanel";

const date = (value: string | null) => (value ? new Date(value).toLocaleString() : "Not stated");

const TYPES: Record<Finding["type"], string> = {
  sa_token: "Service account token",
  kubeconfig: "Kubeconfig",
  eks_token: "EKS token",
};

function checks(f: Finding) {
  return [
    { name: "Read offline", result: <span className="text-sm">{TYPES[f.type]}</span> },
    {
      name: "Token signature against public keys",
      result: (
        <>
          <Badge value={f.signature} />
          {f.proof && (
            <p className="mt-1 break-all font-mono text-xs text-muted">
              key {f.proof.kid || "(none)"} · {f.proof.alg} · {f.proof.jwks_uri}
            </p>
          )}
        </>
      ),
    },
    { name: "Server certificate against the CA", result: <Badge value={f.ca_match} /> },
    { name: "Owner guess", result: <span className="text-sm">{f.owners.length ? `${f.owners.length} found` : "No evidence"}</span> },
  ];
}

const who = (f: Finding) => {
  if (!f.identity) return "Not stated";
  const { kind, name, namespace, groups } = f.identity;
  if (kind === "service_account") return `Service account ${namespace}/${name}`;
  return groups.length ? `User ${name} (${groups.join(", ")})` : `User ${name}`;
};

function ResolutionPicker({ finding }: { finding: Finding }) {
  const [value, setValue] = useState(finding.resolution);
  const [error, setError] = useState("");

  async function save(next: Resolution) {
    const before = value;
    setValue(next);
    setError("");
    try {
      await api.setResolution(String(finding.id), next);
    } catch (e) {
      setValue(before);
      setError((e as Error).message);
    }
  }

  return (
    <label className="flex flex-wrap items-center gap-2 text-sm text-muted">
      Follow-up
      <select value={value} onChange={(e) => save(e.target.value as Resolution)}
        className="border-2 border-line bg-panel px-2 py-1 text-ink">
        <option value="open">Open</option>
        <option value="reported">Reported to owner</option>
        <option value="rotated">Rotated</option>
      </select>
      {error && <span role="alert">{error}</span>}
    </label>
  );
}

export default function FindingDetail() {
  const { id = "" } = useParams();
  const { data: f, error, retry } = useLoad(() => api.get(id), id);

  if (error) return <ErrorState message={error} onRetry={retry} />;
  if (!f) return <Loader label="Loading finding" />;

  const cluster = f.cluster
    ? [f.cluster.provider, f.cluster.name, f.cluster.location && `(${f.cluster.location})`].filter(Boolean).join(" ")
    : "Not identified";
  const facts: [string, string][] = [
    ["Cluster", cluster],
    ["Issuer", f.issuer ?? "None"],
    ["Server", f.server ?? "None"],
    ["Claims to be", who(f)],
    ["Expires", date(f.expires_at)],
    ["Found at", f.sources.length ? f.sources.join("\n") : "Not given"],
    ["First seen", date(f.created_at)],
    ["Last seen", `${date(f.last_seen_at)} (seen ${f.times_seen} ${f.times_seen === 1 ? "time" : "times"})`],
    ["Fingerprint", f.fingerprint],
  ];

  return (
    <div className="space-y-4">
      <Link to="/findings" className="text-sm text-muted underline">All findings</Link>
      <div>
        <h1 className="mb-2 break-words text-2xl font-semibold">{title(f)}</h1>
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
          <Badge value={f.status} />
          <ResolutionPicker key={f.id} finding={f} />
        </div>
        {f.status === "possibly_live" && <p className="mt-1 text-sm text-muted">Revocation has not been checked.</p>}
      </div>
      <Card>
        <h2 className="mb-2 flex flex-wrap items-center gap-3 font-semibold">Risk <Badge value={f.risk} /></h2>
        <ul className="list-disc pl-5 text-sm text-muted">{f.risk_reasons.map((r) => <li key={r}>{r}</li>)}</ul>
      </Card>
      <div className="grid gap-4 lg:grid-cols-[3fr_2fr]">
        <Card>
          <h2 className="mb-4 font-semibold">Facts</h2>
          <dl className="space-y-3">
            {facts.map(([name, value]) => (
              <div key={name} className="sm:grid sm:grid-cols-[110px_1fr] sm:gap-4">
                <dt className="text-sm text-muted">{name}</dt>
                <dd className="whitespace-pre-line break-all font-mono text-sm">{value}</dd>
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
      {f.limits.length > 0 && (
        <Card>
          <h2 className="mb-2 font-semibold">What KubeProof could not check</h2>
          <ul className="list-disc pl-5 text-sm text-muted">{f.limits.map((n) => <li key={n}>{n}</li>)}</ul>
        </Card>
      )}
      <Card>
        <h2 className="mb-4 font-semibold">Likely owner</h2>
        {f.owners.length === 0 ? (
          <p className="text-sm text-muted">
            Unknown. There is not enough evidence to name an owner. Owners can <Link to="/registry" className="underline">register their clusters</Link> so leaks reach them.
          </p>
        ) : (
          <ul className="space-y-4">
            {f.owners.map((o) => (
              <li key={o.name}>
                <p className="break-words font-semibold">{o.name} <span className="text-sm font-normal text-muted">{o.confidence} confidence</span></p>
                {o.contact && <p className="break-all text-sm">Contact: {o.contact}</p>}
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
