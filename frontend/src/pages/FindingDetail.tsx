import { Link, useParams } from "react-router-dom";
import { useState } from "react";
import { api, type FindingDetail as Detail, type KillStep, type Resolution } from "../api";
import { Badge, Button, Card, ErrorState, Loader, duration } from "../components/ui";
import { useLoad } from "../components/useLoad";
import { title } from "./Findings";
import ReportPanel from "./ReportPanel";

const date = (value: string | null) => (value ? new Date(value).toLocaleString() : "Not stated");

const TYPES: Record<Detail["type"], string> = {
  sa_token: "Service account token",
  kubeconfig: "Kubeconfig",
  eks_token: "EKS token",
};

const SOURCE: Record<string, string> = {
  public: "seen from outside, in what the cluster publishes",
  owner: "confirmed inside the cluster by its owner's agent",
  time: "it expired",
};

const CONFIRM: Record<KillStep["confirm"], string> = {
  public: "KubeProof sees this from outside",
  agent: "your agent confirms this",
  time: "dies on its own",
  none: "nobody can confirm this without using it",
};

const EVENT: Record<string, string> = {
  found: "Found", reanalyzed: "Seen again", rechecked: "Checked again", agent_report: "Agent report",
  agent_checked: "Agent checked", killed: "Killed", kill_refused: "Kill refused", kill_approved: "Kill approved", disclosed: "Sent to the owner",
  resolution: "Follow-up changed",
};

function checks(f: Detail) {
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
    { name: "Owner's agent can check it", result: <span className="text-sm">{f.agent_check ? f.agent_check.replace("_", " ") : "No"}</span> },
  ];
}

const who = (f: Detail) => {
  if (!f.identity) return "Not stated";
  const { kind, name, namespace, groups } = f.identity;
  if (kind === "service_account") return `Service account ${namespace}/${name}`;
  return groups.length ? `User ${name} (${groups.join(", ")})` : `User ${name}`;
};

function ResolutionPicker({ finding }: { finding: Detail }) {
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

function Alive({ f, onChange }: { f: Detail; onChange: (next: Detail) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const open = !["dead", "invalid", "no_secret"].includes(f.liveness);

  async function checkNow() {
    setBusy(true);
    setError("");
    try {
      onChange(await api.recheck(String(f.id)));
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  }

  const tone = f.liveness === "dead" || f.liveness === "defanged" ? "border-ok!" :
    f.liveness === "live" || f.liveness === "live_unrevocable" ? "border-bad!" : "";
  return (
    <Card className={tone}>
      <p className="text-sm text-muted">Is it still alive?</p>
      <div className="mt-1 flex flex-wrap items-center gap-x-6 gap-y-2">
        <span className="font-pixel text-2xl"><Badge value={f.liveness} /></span>
        {f.liveness_source && <span className="text-sm text-muted">{SOURCE[f.liveness_source]}</span>}
      </div>
      <ul className="mt-3 list-disc space-y-1 pl-5 text-sm">{f.liveness_reasons.map((r) => <li key={r}>{r}</li>)}</ul>
      {f.pending && <p role="status" className="mt-3 border-l-4 border-accent pl-3 text-sm">{f.pending}</p>}
      {f.time_to_dead_seconds !== null && f.liveness === "dead" && (
        <p className="mt-3 text-sm">Proven dead <strong>{duration(f.time_to_dead_seconds)}</strong> after KubeProof found it.</p>
      )}
      {f.certificate && (
        <p className="mt-2 text-sm">
          {f.certificate.revoked_at ? (
            <>The death certificate was withdrawn: {f.certificate.revoked_reason}</>
          ) : (
            <>Signed death certificate: <Link to={`/certificates/${f.certificate.public_id}`} className="underline">anyone can check it</Link></>
          )}
        </p>
      )}
      <div className="mt-4 flex flex-wrap items-center gap-3">
        {open && <Button variant="secondary" onClick={checkNow} disabled={busy}>{busy ? "Checking" : "Check now"}</Button>}
        <span className="text-sm text-muted">Last checked {date(f.liveness_checked_at)}</span>
        {error && <span role="alert" className="text-sm text-bad">{error}</span>}
      </div>
      {open && f.agent_check && (
        <p className="mt-2 text-sm text-muted">"Check now" also asks the owner's KubeProof agent to look inside the cluster on its next round.</p>
      )}
    </Card>
  );
}

function ApproveKill({ f, onChange }: { f: Detail; onChange: (next: Detail) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const a = f.kill_approval;
  if (!a || !a.can_approve) return null;

  async function approve() {
    setBusy(true);
    setError("");
    try {
      onChange(await api.approveKill(String(f.id)));
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  }

  return (
    <Card className="border-accent!">
      <h2 className="font-semibold">Your cluster asks before each kill</h2>
      {a.approved_at ? (
        <p className="mt-2 text-sm">
          Approved by {a.approved_by} at {date(a.approved_at)}. Your agent kills it on its next check, within the hour,
          if nothing depends on it, then KubeProof confirms it is dead.
        </p>
      ) : (
        <>
          <p className="mt-2 text-sm text-muted">
            Your agent will delete only the one object this credential depends on, and only if nothing else needs it.
            The approval is for this credential, once, and lapses after an hour.
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <Button onClick={approve} disabled={busy}>{busy ? "Approving" : "Approve kill"}</Button>
            {error && <span role="alert" className="text-sm text-bad">{error}</span>}
          </div>
        </>
      )}
    </Card>
  );
}

function KillPlan({ f }: { f: Detail }) {
  return (
    <Card>
      <h2 className="mb-4 font-semibold">How to kill it</h2>
      <ol className="space-y-4">
        {f.kill_plan.map((step, i) => (
          <li key={step.do} className="grid grid-cols-[28px_1fr] gap-2">
            <span className="font-pixel text-sm text-accent">{i + 1}.</span>
            <span>
              <span className="block text-sm">{step.do}</span>
              <span className="mt-1 inline-block border border-line px-2 py-0.5 font-pixel text-xs text-muted">{CONFIRM[step.confirm]}</span>
            </span>
          </li>
        ))}
      </ol>
    </Card>
  );
}

function Permissions({ f }: { f: Detail }) {
  if (!f.permissions) return null;
  return (
    <Card>
      <h2 className="mb-1 flex flex-wrap items-center gap-3 font-semibold">
        What it may do <span className="border border-line px-2 py-0.5 font-pixel text-xs">{f.permissions.tier}</span>
      </h2>
      <p className="mb-3 text-sm text-muted">Asked of the owner's own cluster with SubjectAccessReview. Nobody used the credential.</p>
      <ul className="grid gap-2 sm:grid-cols-2">
        {f.permissions.checks.map((c) => (
          <li key={c.what} className="flex items-center gap-2 text-sm">
            <span className={`size-2 ${c.allowed ? "bg-bad" : "bg-line"}`} aria-hidden="true" />
            <span className={c.allowed ? "" : "text-muted"}>{c.allowed ? "May" : "May not"} {c.what}</span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function Timeline({ f }: { f: Detail }) {
  return (
    <Card>
      <h2 className="mb-1 font-semibold">Timeline</h2>
      <p className="mb-4 text-sm text-muted">
        Each event is chained by hash in your workspace's ledger, so it cannot be changed later without showing.
      </p>
      <ol className="space-y-4 border-l-2 border-line pl-4">
        {f.events.map((e, i) => (
          <li key={`${e.ledger_hash}-${i}`}>
            <p className="flex flex-wrap items-center gap-x-3 text-sm">
              <span className="font-pixel">{EVENT[e.kind] ?? e.kind}</span>
              {e.liveness_to && e.liveness_to !== e.liveness_from && <Badge value={e.liveness_to} />}
              <span className="text-muted">{date(e.created_at)}</span>
            </p>
            {e.detail && <p className="mt-1 text-sm text-muted">{e.detail}</p>}
            {e.ledger_hash && <p className="mt-1 font-mono text-xs text-muted">ledger {e.ledger_hash.slice(0, 16)}</p>}
          </li>
        ))}
      </ol>
    </Card>
  );
}

function SendToOwner({ f, onChange }: { f: Detail; onChange: (next: Detail) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (f.access !== "finder" || (f.disclosure_targets.length === 0 && f.disclosed_to.length === 0)) return null;

  async function send(clusterId: number) {
    setBusy(true);
    setError("");
    try {
      onChange(await api.disclose(String(f.id), clusterId));
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  }

  return (
    <Card>
      <h2 className="mb-1 font-semibold">Send it to the owner</h2>
      <p className="mb-4 text-sm text-muted">
        The cluster's owner registered with KubeProof. Sending it puts it in their list, and their agent checks it
        inside the cluster. You see the result here, and nobody has to use the credential.
      </p>
      <ul className="space-y-3">
        {f.disclosure_targets.map((t) => (
          <li key={t.cluster_id} className="flex flex-wrap items-center gap-3">
            <span className="font-semibold">{t.owner_name}</span>
            <span className="text-sm text-muted">{t.proven ? "proven to be their cluster" : "matched by a public CA certificate only"}</span>
            {t.sent ? <span className="text-sm">Sent</span> : <Button onClick={() => send(t.cluster_id)} disabled={busy}>Send</Button>}
          </li>
        ))}
      </ul>
      {error && <p role="alert" className="mt-3 text-sm text-bad">{error}</p>}
    </Card>
  );
}

export default function FindingDetail() {
  const { id = "" } = useParams();
  const { data, error, retry } = useLoad(() => api.get(id), id);
  const [fresh, setFresh] = useState<Detail | null>(null);
  const f = fresh && String(fresh.id) === id ? fresh : data;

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
    [f.fingerprint_kind === "keyed" ? "Fingerprint (keyed)" : "Fingerprint", f.fingerprint],
  ];

  return (
    <div className="space-y-4">
      <Link to="/findings" className="text-sm text-muted underline">All findings</Link>
      <div>
        <h1 className="mb-2 break-words text-2xl font-semibold">{title(f)}</h1>
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
          <span className="flex items-center gap-2 text-sm text-muted">Risk <Badge value={f.risk} /></span>
          <ResolutionPicker key={f.id} finding={f} />
        </div>
      </div>
      {f.access === "owner" && (
        <Card className="border-accent!">
          <p className="text-sm">
            Someone found this leak and sent it to you, because it comes from a cluster you registered. Your agent checks it
            on its next round.
          </p>
        </Card>
      )}
      <Alive f={f} onChange={setFresh} />
      <ApproveKill f={f} onChange={setFresh} />
      <KillPlan f={f} />
      <Permissions f={f} />
      <SendToOwner f={f} onChange={setFresh} />
      <Card>
        <h2 className="mb-2 flex flex-wrap items-center gap-3 font-semibold">Why the risk is {f.risk}</h2>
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
      <Timeline f={f} />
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
      <ReportPanel key={`${id}-${f.liveness}`} id={id} />
    </div>
  );
}
