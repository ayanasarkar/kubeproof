import { useState } from "react";
import { api, type Challenge, type Registration } from "../api";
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

export default function Registry() {
  const [version, setVersion] = useState(0);
  const { data, error, retry } = useLoad(api.registrations, `registry-${version}`);
  const [removeError, setRemoveError] = useState("");

  async function remove(id: number) {
    setRemoveError("");
    try {
      await api.unregister(id);
      setVersion((v) => v + 1);
    } catch (e) {
      setRemoveError((e as Error).message);
    }
  }

  return (
    <div className="space-y-4">
      <h1 className="font-pixel text-2xl">Register</h1>
      <RegisterForm onDone={() => setVersion((v) => v + 1)} />
      <h2 className="pt-2 font-semibold">Your clusters</h2>
      {error ? <ErrorState message={error} onRetry={retry} /> : !data ? <Loader label="Loading your clusters" /> :
        data.length === 0 ? <EmptyState title="No clusters registered yet" /> : (
          <ul className="space-y-3">
            {data.map((r) => (
              <li key={r.id}>
                <Card className="flex flex-wrap items-center gap-3">
                  <div className="min-w-0 flex-1">
                    <p className="font-semibold">{r.owner_name} <span className="text-sm font-normal text-muted">{r.contact}</span></p>
                    <p className="break-all font-mono text-xs text-muted">{r.issuer ?? `CA ${r.ca_fingerprint}`}</p>
                  </div>
                  <Button variant="secondary" onClick={() => remove(r.id)}>Remove</Button>
                </Card>
              </li>
            ))}
          </ul>
        )}
      {removeError && <p role="alert" className="text-sm text-bad">{removeError}</p>}
    </div>
  );
}
