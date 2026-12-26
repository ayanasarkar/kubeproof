import { useRef, useState, type ChangeEvent } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";
import { Button, Card, ErrorState, Loader } from "../components/ui";

// Same limit as the backend (64 KB).
const MAX_BYTES = 64 * 1024;

// The pasted text is a secret. It lives only in this component's memory:
// never in localStorage, the URL or the console.
export default function Analyze() {
  const [text, setText] = useState("");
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

  async function analyze() {
    setLoading(true);
    setError("");
    try {
      const finding = await api.analyze(text);
      setText("");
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
          Paste a service account token or a kubeconfig. KubeProof does not log in with it or save it.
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
        <div className="mt-4 flex flex-wrap gap-3">
          <Button onClick={analyze} disabled={loading || !text.trim()}>Analyze</Button>
          <Button variant="secondary" onClick={() => fileInput.current?.click()} disabled={loading}>
            Choose file
          </Button>
        </div>
      </Card>
      {loading && <Loader label="Analyzing the credential" />}
      {error && <ErrorState message={error} onRetry={startAgain} />}
    </div>
  );
}
