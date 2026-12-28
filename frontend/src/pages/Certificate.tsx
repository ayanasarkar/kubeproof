import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, type Certificate as Cert, type Envelope, USE_MOCK } from "../api";
import ThemeToggle from "../components/ThemeToggle";
import { Card, ErrorState, Loader, duration } from "../components/ui";
import { useLoad } from "../components/useLoad";
import { Logo } from "../landing/shared";

const bytes = (b64: string) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

// DSSE: PAE(type, body) = "DSSEv1" SP len(type) SP type SP len(body) SP body
function pae(type: string, body: Uint8Array) {
  const enc = new TextEncoder();
  const head = enc.encode(`DSSEv1 ${enc.encode(type).length} ${type} ${body.length} `);
  const out = new Uint8Array(head.length + body.length);
  out.set(head);
  out.set(body, head.length);
  return out;
}

/** Checks a DSSE envelope's Ed25519 signature here, in the browser. */
async function verify(envelope: Envelope, publicKeyB64: string): Promise<boolean> {
  const key = await crypto.subtle.importKey("raw", bytes(publicKeyB64), { name: "Ed25519" }, false, ["verify"]);
  const message = pae(envelope.payloadType, bytes(envelope.payload));
  for (const s of envelope.signatures) {
    if (await crypto.subtle.verify({ name: "Ed25519" }, key, bytes(s.sig), message)) return true;
  }
  return false;
}

type Check = "checking" | "valid" | "invalid" | "unsupported";

function useChecks(c: Cert | undefined) {
  const [server, setServer] = useState<Check>("checking");
  const [agent, setAgent] = useState<Check | null>(null);
  useEffect(() => {
    if (!c || USE_MOCK) return;
    let current = true;
    verify(c.envelope, c.server_key.public_key)
      .then((ok) => current && setServer(ok ? "valid" : "invalid"))
      .catch(() => current && setServer("unsupported"));
    const { agent: who, attestation } = c.statement.evidence;
    if (who && attestation) {
      setAgent("checking");
      verify(attestation, who.public_key)
        .then((ok) => current && setAgent(ok ? "valid" : "invalid"))
        .catch(() => current && setAgent("unsupported"));
    }
    return () => { current = false; };
  }, [c]);
  return { server, agent };
}

const SAY: Record<Check, string> = {
  checking: "Checking the signature in your browser",
  valid: "Signature valid: checked in your browser with KubeProof's public key",
  invalid: "Signature NOT valid: this certificate was changed, or was not signed by this KubeProof",
  unsupported: "Your browser cannot check Ed25519 signatures. Use: kubeproof-agent verify certificate.json",
};

export default function Certificate() {
  const { id = "" } = useParams();
  const { data: c, error, retry } = useLoad(() => api.certificate(id), id);
  const { server, agent } = useChecks(c);

  function download() {
    if (!c) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(c, null, 2)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `kubeproof-certificate-${c.public_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const s = c?.statement;
  const cluster = s?.subject.cluster
    ? [s.subject.cluster.provider, s.subject.cluster.name, s.subject.cluster.location].filter(Boolean).join(" · ")
    : "Not identified";
  return (
    <div className="min-h-screen">
      <header className="flex items-center justify-between border-b border-line px-4 py-3 sm:px-8">
        <Link to="/"><Logo /></Link>
        <ThemeToggle />
      </header>
      <main className="mx-auto max-w-[760px] space-y-4 px-4 py-8 sm:px-8">
        <h1 className="font-pixel text-2xl">Death certificate</h1>
        {error ? <ErrorState message={error} onRetry={retry} /> : !c || !s ? <Loader label="Loading the certificate" /> : (
          <>
            <Card className={c.revoked_at ? "border-bad!" : server === "valid" ? "border-ok!" : server === "invalid" ? "border-bad!" : ""}>
              <p className="font-pixel text-xl">{c.revoked_at ? "Withdrawn" : "This leaked credential is dead."}</p>
              {c.revoked_at && <p className="mt-2 text-sm">Withdrawn on {new Date(c.revoked_at).toLocaleString()}: {c.revoked_reason}</p>}
              <p role="status" className="mt-3 text-sm">{USE_MOCK ? "Sample certificate: there is no signature to check." : SAY[server]}</p>
              {agent && <p className="mt-1 text-sm">The cluster owner's agent observation inside: {SAY[agent].replace("KubeProof's public key", "the agent's key")}</p>}
            </Card>
            <Card>
              <dl className="space-y-3">
                {([
                  ["Credential", `${s.subject.credential_type} · fingerprint ${s.subject.fingerprint}`],
                  ["Cluster", cluster],
                  ["Proven by", s.proven_by === "owner" ? "the cluster owner's own agent, inside the cluster" :
                    s.proven_by === "public" ? "what the cluster publishes, seen twice" : "expiry"],
                  ["Found", new Date(s.first_seen).toLocaleString()],
                  ["Dead", s.dead_at ? new Date(s.dead_at).toLocaleString() : "-"],
                  ["Lived after it was found", s.time_to_dead_seconds === null ? "-" : duration(s.time_to_dead_seconds)],
                  ["Logged in with it", s.logged_in_with_the_credential ? "yes" : "No. Nobody used the credential to prove this."],
                  ["Ledger", `entry ${s.ledger.seq} · ${s.ledger.entry_hash}`],
                ] as [string, string][]).map(([name, value]) => (
                  <div key={name} className="sm:grid sm:grid-cols-[170px_1fr] sm:gap-4">
                    <dt className="text-sm text-muted">{name}</dt>
                    <dd className="break-all text-sm">{value}</dd>
                  </div>
                ))}
              </dl>
              <h2 className="mt-6 font-semibold">Why</h2>
              <ul className="mt-2 list-disc pl-5 text-sm">{s.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
            </Card>
            <Card>
              <h2 className="font-semibold">Check it yourself</h2>
              <p className="mt-1 text-sm text-muted">
                The certificate is a DSSE envelope signed with Ed25519. Download it and run{" "}
                <code className="font-mono">kubeproof-agent verify -server {window.location.origin} certificate.json</code>.
                It checks KubeProof's signature and, when the owner's agent proved it, the agent's own signed observation.
              </p>
              <button type="button" onClick={download} className="mt-3 underline">Download certificate.json</button>
              <p className="mt-3 break-all font-mono text-xs text-muted">server key {c.server_key.keyid}</p>
            </Card>
          </>
        )}
      </main>
    </div>
  );
}
