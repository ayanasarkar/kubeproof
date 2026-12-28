import { useRef, useState, type ChangeEvent } from "react";
import { useNavigate } from "react-router-dom";
import { api, type Sample } from "../api";
import { Button, Card, ErrorState, Loader } from "../components/ui";
import { useLoad } from "../components/useLoad";

// Same limit as the backend (64 KB).
const MAX_BYTES = 64 * 1024;

function Samples({ onPick, disabled }: { onPick: (sample: Sample) => void; disabled: boolean }) {
  const { data, error, retry } = useLoad(api.samples, "samples");
  if (error) return <ErrorState message={error} onRetry={retry} />;
  if (!data) return <Loader label="Loading samples" />;
  if (data.length === 0) return null;
  return (
    <Card>
      <h2 className="font-pixel text-lg">Try a sample</h2>
      <p className="mt-1 text-sm text-muted">
        No leaked key at hand? Each sample is invented or already expired, and each one gives a different answer.
      </p>
      <ul className="mt-4 grid gap-3 sm:grid-cols-2">
        {data.map((sample) => (
          <li key={sample.id}>
            <button type="button" disabled={disabled} onClick={() => onPick(sample)}
              className="h-full w-full border-2 border-line bg-bg p-3 text-left hover:border-accent disabled:opacity-50">
              <span className="block font-pixel text-sm">{sample.title}</span>
              <span className="mt-1 block text-sm text-muted">{sample.shows}</span>
            </button>
          </li>
        ))}
      </ul>
    </Card>
  );
}

// The pasted text is a secret. It lives only in this component's memory:
// never in localStorage, the URL or the console.
export default function Analyze() {
  const [text, setText] = useState("");
  const [serverCert, setServerCert] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const fileInput = useRef<HTMLInputElement>(null);
  const box = useRef<HTMLTextAreaElement>(null);
  const navigate = useNavigate();

  async function readFile(event: ChangeEvent<HTMLInputElement>) {
    const input = event.target;
    const file = input.files?.[0];
    input.value = ""; // so the same file can be chosen again
    if (!file) return;
    setError("");
    if (file.size > MAX_BYTES) {
      setError("That file is too large (64 KB limit).");
      return;
    }
    try {
      setText(await file.text());
    } catch {
      setError("That file could not be read.");
    }
  }

  async function analyze(credential: string, source?: string, cert?: string) {
    setLoading(true);
    setError("");
    try {
      const finding = await api.analyze(credential, source, cert);
      setText("");
      setServerCert("");
      navigate(`/findings/${finding.id}`);
    } catch (e) {
      setText(""); // clear the secret after a failure too
      setError((e as Error).message);
      setLoading(false);
    }
  }

  function startAgain() {
    setError("");
    box.current?.focus();
  }

  return (
    <div className="space-y-4">
      <h1 className="font-pixel text-2xl">Analyze</h1>
      <Card>
        <label htmlFor="credential" className="block text-sm text-muted">
          Paste a service account token, an EKS token or a kubeconfig. KubeProof does not log in with it or save it.
        </label>
        <textarea
          id="credential"
          ref={box}
          value={text}
          onChange={(e) => setText(e.target.value)}
          disabled={loading}
          rows={14}
          spellCheck={false}
          autoComplete="off"
          autoCorrect="off"
          autoCapitalize="off"
          className="mt-3 block w-full resize-y border-2 border-line bg-bg p-3 font-mono text-sm text-ink disabled:opacity-50"
        />
        <input ref={fileInput} type="file" onChange={readFile} className="hidden" />
        <details className="mt-3 text-sm">
          <summary className="cursor-pointer text-muted">Add the API server's certificate (optional, for kubeconfigs)</summary>
          <p className="mt-2 text-muted">
            KubeProof compares it with the CA in the kubeconfig, which proves the file belongs to that server.
            Get it with <code className="font-mono">openssl s_client -connect HOST:6443 -showcerts</code>: that is a TLS handshake, not a login.
          </p>
          <textarea
            aria-label="Server certificate (PEM)"
            value={serverCert}
            onChange={(e) => setServerCert(e.target.value)}
            disabled={loading}
            rows={5}
            spellCheck={false}
            placeholder="-----BEGIN CERTIFICATE-----"
            className="mt-2 block w-full resize-y border-2 border-line bg-bg p-3 font-mono text-sm text-ink disabled:opacity-50"
          />
        </details>
        <div className="mt-4 flex flex-wrap gap-3">
          <Button onClick={() => analyze(text, undefined, serverCert)} disabled={loading || !text.trim()}>Analyze</Button>
          <Button variant="secondary" onClick={() => fileInput.current?.click()} disabled={loading}>
            Choose file
          </Button>
        </div>
      </Card>
      {loading && <Loader label="Analyzing the credential" />}
      {error && <ErrorState message={error} onRetry={startAgain} />}
      <Samples disabled={loading} onPick={(s) => analyze(s.credential, `sample: ${s.title}`)} />
    </div>
  );
}
