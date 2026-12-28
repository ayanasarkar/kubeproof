import { useState } from "react";
import { api } from "../api";
import { Button, Card, EmptyState, ErrorState, Loader } from "../components/ui";
import { useLoad } from "../components/useLoad";

const field = "mt-1 block w-full border-2 border-line bg-bg px-3 py-2 text-sm text-ink";
const code = "mt-2 overflow-x-auto whitespace-pre border-2 border-line bg-bg p-3 font-mono text-xs";

export default function Settings() {
  const workspace = useLoad(api.workspace, "workspace");
  const [version, setVersion] = useState(0);
  const keys = useLoad(api.keys, `keys-${version}`);
  const [name, setName] = useState("ci");
  const [made, setMade] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function create() {
    setBusy(true);
    setError("");
    try {
      setMade((await api.createKey(name)).key);
      setVersion((v) => v + 1);
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  }

  async function revoke(id: number) {
    setError("");
    try {
      await api.revokeKey(id);
      setVersion((v) => v + 1);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <div className="space-y-4">
      <h1 className="font-pixel text-2xl">Settings</h1>
      <Card>
        <h2 className="font-semibold">Workspace</h2>
        {workspace.error ? <ErrorState message={workspace.error} onRetry={workspace.retry} /> : !workspace.data ? <Loader label="Loading" /> : (
          <p className="mt-2 text-sm">
            {workspace.data.name} <span className="text-muted">· you are {workspace.data.role}</span>
          </p>
        )}
        <p className="mt-2 text-sm text-muted">
          Your findings, clusters, agents and keys belong to this workspace only. Nobody else sees a finding unless you
          send it to the owner of its cluster.
        </p>
      </Card>

      <Card>
        <h2 className="font-semibold">Scanner keys</h2>
        <p className="mt-1 text-sm text-muted">
          The scanner uses a key to send what it finds to this workspace. A key can only send findings, never read them.
          KubeProof keeps only its SHA-256, so it is shown once.
        </p>
        <div className="mt-4 flex flex-wrap items-end gap-3">
          <label className="text-sm text-muted">Name
            <input className={field} value={name} onChange={(e) => setName(e.target.value)} maxLength={80} />
          </label>
          <Button onClick={create} disabled={busy || !name.trim()}>Make a key</Button>
        </div>
        {made && (
          <div className="mt-4" role="status">
            <p className="text-sm">Copy it now; it will not be shown again.</p>
            <pre className={code}>{`export KUBEPROOF_API_KEY=${made}
kubeproof-scan -send -allow-remote -api ${window.location.origin}/api .`}</pre>
          </div>
        )}
        {error && <p role="alert" className="mt-3 text-sm text-bad">{error}</p>}
        <div className="mt-6">
          {keys.error ? <ErrorState message={keys.error} onRetry={keys.retry} /> : !keys.data ? <Loader label="Loading keys" /> :
            keys.data.length === 0 ? <EmptyState title="No keys yet" /> : (
              <ul className="divide-y divide-line border-2 border-line">
                {keys.data.map((k) => (
                  <li key={k.id} className="flex flex-wrap items-center gap-3 px-4 py-3 text-sm">
                    <span className="font-semibold">{k.name}</span>
                    <span className="font-mono text-xs text-muted">{k.prefix}…</span>
                    <span className="text-muted">last used {k.last_used_at ? new Date(k.last_used_at).toLocaleString() : "never"}</span>
                    <Button variant="secondary" onClick={() => revoke(k.id)} className="ml-auto">Revoke</Button>
                  </li>
                ))}
              </ul>
            )}
        </div>
      </Card>
    </div>
  );
}
