import { useState } from "react";
import { api, type Challenge, type Enrollment, type Registration } from "../api";
import { Button, Card, EmptyState, ErrorState, Loader } from "../components/ui";
import { useLoad } from "../components/useLoad";

const field = "mt-1 block w-full border-2 border-line bg-bg px-3 py-2 text-sm text-ink";
const code = "mt-2 overflow-x-auto whitespace-pre border-2 border-line bg-bg p-3 font-mono text-xs";

const tokenSteps = (aud: string) => `kubectl create serviceaccount kubeproof-verify -n default
kubectl create token kubeproof-verify -n default --audience ${aud} --duration 10m
# after registering:
kubectl delete serviceaccount kubeproof-verify -n default`;

const certSteps = (aud: string) => `# on a control-plane node. kubeadm keeps the CA in /etc/kubernetes/pki,
# k3s in /var/lib/rancher/k3s/server/tls (server-ca.crt and server-ca.key)
openssl req -new -newkey rsa:2048 -nodes -keyout kubeproof.key -subj "/CN=${aud}" -out kubeproof.csr
openssl x509 -req -in kubeproof.csr -CA /etc/kubernetes/pki/ca.crt -CAkey /etc/kubernetes/pki/ca.key \\
  -set_serial "0x$(openssl rand -hex 8)" -days 1 -out kubeproof.crt
cat kubeproof.crt`;

function RegisterForm({ onDone }: { onDone: () => void }) {
  const [owner, setOwner] = useState("");
  const [contact, setContact] = useState("");
  const [method, setMethod] = useState<Registration["method"]>("token");
  const [challenge, setChallenge] = useState<Challenge | null>(null);
  const [proof, setProof] = useState("");
  const [ca, setCa] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState("");

  async function getCode() {
    setBusy(true);
    setError("");
    try {
      setChallenge(await api.challenge());
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  }

  async function register() {
    if (!challenge) return;
    setBusy(true);
    setError("");
    try {
      await api.register({ owner_name: owner, contact, method, nonce: challenge.nonce, proof,
        ...(method === "certificate" ? { ca_certificate: ca } : {}) });
      setDone(`Registered. Leaks of this cluster will now name ${owner}.`);
      setProof("");
      setCa("");
      setChallenge(null);
      onDone();
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  }

  return (
    <Card>
      <h2 className="font-pixel text-lg">Register a cluster you own</h2>
      <p className="mt-1 text-sm text-muted">
        When a leaked key from your cluster turns up, KubeProof names you and shows your contact. You prove control
        first, so nobody can register a cluster that is not theirs. Neither proof gives KubeProof a working key.
      </p>
      <div className="mt-4 grid gap-4 sm:grid-cols-2">
        <label className="text-sm text-muted">Owner name
          <input className={field} value={owner} onChange={(e) => setOwner(e.target.value)} maxLength={120} />
        </label>
        <label className="text-sm text-muted">Where reports should go (email or https link)
          <input className={field} value={contact} onChange={(e) => setContact(e.target.value)} maxLength={254} />
        </label>
      </div>
      <fieldset className="mt-4">
        <legend className="text-sm text-muted">How to prove it</legend>
        <div className="mt-2 flex flex-wrap gap-4 text-sm">
          {([["token", "Managed cluster (GKE, EKS, AKS)"], ["certificate", "Self-managed (CA key)"]] as const).map(([value, text]) => (
            <label key={value} className="flex items-center gap-2">
              <input type="radio" name="method" checked={method === value} onChange={() => setMethod(value)} />
              {text}
            </label>
          ))}
        </div>
      </fieldset>
      {!challenge ? (
        <div className="mt-4">
          <Button onClick={getCode} disabled={busy || !owner.trim() || !contact.trim()}>Get a code</Button>
        </div>
      ) : (
        <div className="mt-4 space-y-4">
          <div>
            <p className="text-sm">
              Your code is <span className="font-mono">{challenge.audience}</span>. It works once, for one hour.
              Run this with access to the cluster:
            </p>
            <pre className={code}>{method === "token" ? tokenSteps(challenge.audience) : certSteps(challenge.audience)}</pre>
            <p className="mt-2 text-sm text-muted">
              {method === "token"
                ? "The token is made for KubeProof's code only: your API server refuses tokens made for another audience."
                : "Only someone with the CA key can sign this certificate. It names no user and expires in a day."}
            </p>
          </div>
          {method === "certificate" && (
            <label className="block text-sm text-muted">The CA certificate from your kubeconfig (certificate-authority-data, base64 is fine)
              <textarea className={`${field} font-mono`} rows={4} value={ca} onChange={(e) => setCa(e.target.value)} spellCheck={false} />
            </label>
          )}
          <label className="block text-sm text-muted">{method === "token" ? "The token kubectl printed" : "kubeproof.crt"}
            <textarea className={`${field} font-mono`} rows={4} value={proof} onChange={(e) => setProof(e.target.value)} spellCheck={false} />
          </label>
          <div className="flex flex-wrap gap-3">
            <Button onClick={register} disabled={busy || !proof.trim() || (method === "certificate" && !ca.trim())}>Register</Button>
            <Button variant="secondary" onClick={() => setChallenge(null)} disabled={busy}>Start again</Button>
          </div>
        </div>
      )}
      {error && <p role="alert" className="mt-4 text-sm text-bad">{error}</p>}
      {done && <p role="status" className="mt-4 text-sm">{done}</p>}
    </Card>
  );
}

const seen = (value: string | null) => (value ? new Date(value).toLocaleString() : "never");

function install(e: Enrollment) {
  return `# 1. On your laptop: enroll (writes agent.json, which holds the agent's private key)
kubeproof-agent enroll -server ${e.server} -code ${e.code}

# 2. In the cluster: the agent, read-only by default
kubectl apply -f https://raw.githubusercontent.com/ayanasarkar/kubeproof/main/deploy/agent/kubeproof-agent.yaml
kubectl -n kubeproof create secret generic kubeproof-agent --from-file=agent.json=agent.json

# Optional (see deploy/agent/README.md): check legacy and bootstrap tokens, and kill when you allow it
kubectl apply -f https://raw.githubusercontent.com/ayanasarkar/kubeproof/main/deploy/agent/secrets-addon.yaml
kubectl apply -f https://raw.githubusercontent.com/ayanasarkar/kubeproof/main/deploy/agent/kill-addon.yaml`;
}

function ClusterCard({ r, onChange }: { r: Registration; onChange: () => void }) {
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  // reload = false keeps this card mounted, so what it is showing is not lost
  async function act(work: () => Promise<unknown>, reload = true) {
    setBusy(true);
    setError("");
    try {
      await work();
      if (reload) onChange();
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  }

  const policy = r.kill_policy;
  return (
    <Card>
      <div className="flex flex-wrap items-center gap-3">
        <div className="min-w-0 flex-1">
          <p className="font-semibold">{r.owner_name} <span className="text-sm font-normal text-muted">{r.contact}</span></p>
          <p className="break-all font-mono text-xs text-muted">{r.issuer ?? `CA ${r.ca_fingerprint}`}</p>
        </div>
        <Button variant="secondary" onClick={() => act(() => api.unregister(r.id))} disabled={busy}>Remove</Button>
      </div>

      <div className="mt-5 border-t-2 border-line pt-4">
        <h3 className="font-pixel text-sm">Agents in this cluster</h3>
        {r.agents.length === 0 ? (
          <p className="mt-1 text-sm text-muted">
            None yet. An agent checks leaks of this cluster from inside it, so KubeProof can tell you whether they still work,
            and what they may do, without anyone using them.
          </p>
        ) : (
          <ul className="mt-2 space-y-2">
            {r.agents.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center gap-3 text-sm">
                <span className="font-semibold">{a.name}</span>
                <span className="font-mono text-xs text-muted">{a.key_id.slice(0, 12)}</span>
                <span className="text-muted">last seen {seen(a.last_seen_at)}</span>
                <span className="text-muted">{a.can_kill ? "may kill" : "check only"}</span>
                <button type="button" className="underline" disabled={busy}
                  onClick={() => act(() => api.removeAgent(r.id, a.id))}>Remove</button>
              </li>
            ))}
          </ul>
        )}
        {!enrollment ? (
          <div className="mt-3">
            <Button variant="secondary" disabled={busy}
              onClick={() => act(async () => setEnrollment(await api.enrollAgent(r.id)), false)}>Connect an agent</Button>
          </div>
        ) : (
          <div className="mt-3">
            <p className="text-sm">One-time code, valid for an hour: <span className="font-mono">{enrollment.code}</span></p>
            <pre className={code}>{install(enrollment)}</pre>
          </div>
        )}
      </div>

      <div className="mt-5 border-t-2 border-line pt-4">
        <h3 className="font-pixel text-sm">When a leak of this cluster turns up</h3>
        <fieldset className="mt-2 space-y-2 text-sm">
          <label className="flex items-start gap-2">
            <input type="radio" name={`policy-${r.id}`} checked={policy === "report"} disabled={busy}
              onChange={() => act(() => api.setKillPolicy(r.id, "report"))} />
            <span><strong>Check and report.</strong> Agents never change the cluster.</span>
          </label>
          <label className="flex items-start gap-2">
            <input type="radio" name={`policy-${r.id}`} checked={policy === "approve"} disabled={busy}
              onChange={() => act(() => api.setKillPolicy(r.id, "approve"))} />
            <span>
              <strong>Ask me before each kill.</strong> Each finding gets an "Approve kill" button. The agent kills only what
              you approved, within the hour, and only when nothing depends on it.
            </span>
          </label>
          <label className="flex items-start gap-2">
            <input type="radio" name={`policy-${r.id}`} checked={policy === "kill_safe"} disabled={busy}
              onChange={() => act(() => api.setKillPolicy(r.id, "kill_safe"))} />
            <span>
              <strong>Kill it when nothing depends on it.</strong> An agent started with -allow-kill deletes the one pod or
              Secret that keeps the leaked credential working, only if a controller replaces the pod, or no pod uses the
              Secret. At most 10 kills an hour.
            </span>
          </label>
        </fieldset>
      </div>
      {error && <p role="alert" className="mt-3 text-sm text-bad">{error}</p>}
    </Card>
  );
}

export default function Registry() {
  const [version, setVersion] = useState(0);
  const { data, error, retry } = useLoad(api.registrations, `registry-${version}`);
  const refresh = () => setVersion((v) => v + 1);

  return (
    <div className="space-y-4">
      <h1 className="font-pixel text-2xl">Clusters</h1>
      <RegisterForm onDone={refresh} />
      <h2 className="pt-2 font-semibold">Your clusters</h2>
      {error ? <ErrorState message={error} onRetry={retry} /> : !data ? <Loader label="Loading your clusters" /> :
        data.length === 0 ? <EmptyState title="No clusters registered yet" /> : (
          <ul className="space-y-3">
            {data.map((r) => <li key={r.id}><ClusterCard r={r} onChange={refresh} /></li>)}
          </ul>
        )}
    </div>
  );
}
