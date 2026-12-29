// Sample data. Every name and value here is invented.
import type { Certificate, Finding, FindingDetail, Metrics, Registration, Sample } from "./api";

type Base = Omit<Finding, "limits" | "proof" | "sources" | "secret_kind" | "fingerprint_kind" | "claims" |
  "liveness_checked_at" | "permissions" | "pending" | "access" | "time_to_dead_seconds" | "dead_at">;

const gke = (project: string, name: string) => ({
  issuer: `https://container.googleapis.com/v1/projects/${project}/locations/asia-south1/clusters/${name}`,
  cluster: { provider: "GKE", project, location: "asia-south1", name },
});

const base: Base[] = [
  {
    id: 1, type: "sa_token", fingerprint: "9f2c41d07a5be318".repeat(4), ...gke("demo-shop-test", "staging-1"),
    server: null, expires_at: "2030-01-01T00:00:00Z", signature: "verified", ca_match: "not_checked",
    status: "possibly_live", liveness: "possibly_live", liveness_source: "public",
    liveness_reasons: ["It is proven to come from a real cluster and has not expired. Nothing public shows it was revoked; the cluster's owner can confirm with the KubeProof agent."],
    owners: [{ name: "GCP project demo-shop-test", confidence: "medium", evidence: ["Project ID in the token issuer (signature verified)"] }],
    identity: { kind: "service_account", name: "deployer", namespace: "kube-system", groups: [] },
    risk: "high", resolution: "open", times_seen: 2,
    risk_reasons: ["It claims a service account in kube-system, where the powerful accounts live.", "It was proven to belong to a real cluster and has not expired."],
    created_at: "2026-12-25T08:10:00Z", last_seen_at: "2026-12-25T08:10:00Z",
  },
  {
    id: 2, type: "kubeconfig", fingerprint: "411ec9d25e5b6495".repeat(4), issuer: null, cluster: null,
    server: "https://api.example.com:6443", expires_at: "2027-12-25T07:17:36Z", signature: "not_checked",
    ca_match: "matched", status: "possibly_live", liveness: "live_unrevocable", liveness_source: "public",
    liveness_reasons: ["The API server still presents a certificate from the CA in the file, and Kubernetes cannot revoke a client certificate. It works until it expires or the cluster's CA is replaced."],
    owners: [{ name: "example.com", confidence: "high", evidence: ["Name api.example.com in the live server certificate", "Server address in the kubeconfig"] }],
    identity: { kind: "user", name: "kubernetes-admin", namespace: "", groups: ["system:masters"] },
    risk: "critical", resolution: "reported", times_seen: 1,
    risk_reasons: ["The client certificate is in the group system:masters, which has full control of a cluster.", "It was proven to belong to a real cluster and has not expired."],
    created_at: "2026-12-25T07:34:00Z", last_seen_at: "2026-12-25T07:34:00Z",
  },
  {
    id: 3, type: "sa_token", fingerprint: "c07a11be93d2f604".repeat(4), ...gke("sample-lab", "old-cluster"),
    server: null, expires_at: "2027-03-20T00:00:00Z", signature: "verified", ca_match: "not_checked",
    status: "possibly_live", liveness: "dead", liveness_source: "owner",
    liveness_reasons: ["The agent deleted the pod ci/runner-5c8d (its ReplicaSet starts a new one). Then it checked again: the pod no longer exists, so Kubernetes rejects the token.",
      "Checked inside the cluster by the agent lab-agent (key 3e150c1b5047), which signed what it saw."],
    owners: [{ name: "GCP project sample-lab", confidence: "medium", evidence: ["Project ID in the token issuer (signature verified)"] }],
    identity: { kind: "service_account", name: "ci", namespace: "ci", groups: [] },
    risk: "high", resolution: "rotated", times_seen: 1,
    risk_reasons: ["It was proven to belong to a real cluster and has not expired."],
    created_at: "2026-12-24T16:02:00Z", last_seen_at: "2026-12-24T16:02:00Z",
  },
  {
    id: 4, type: "sa_token", fingerprint: "55d18e3fa94c2b70".repeat(4), ...gke("sample-lab", "test-2"),
    server: null, expires_at: "2030-01-01T00:00:00Z", signature: "failed", ca_match: "not_checked",
    status: "unknown", liveness: "invalid", liveness_source: "public",
    liveness_reasons: ["Its signature does not match the issuer's public keys, so it never worked."],
    owners: [{ name: "GCP project sample-lab", confidence: "low", evidence: ["Project ID in the token issuer (not verified)"] }],
    identity: { kind: "service_account", name: "default", namespace: "default", groups: [] },
    risk: "low", resolution: "open", times_seen: 1,
    risk_reasons: ["The signature does not match the issuer's keys, so it is likely altered or forged."],
    created_at: "2026-12-24T12:45:00Z", last_seen_at: "2026-12-24T12:45:00Z",
  },
];

const LIMIT = "KubeProof never logs in with it, so it cannot see whether it was revoked from outside. It re-checks public signs over time, and the cluster's owner can check it from inside with the KubeProof agent.";

export const mockFindings: Finding[] = base.map((f) => ({
  ...f,
  secret_kind: f.type === "kubeconfig" ? "client_cert" : "jwt",
  fingerprint_kind: "sha256",
  claims: null,
  limits: [LIMIT],
  proof: f.signature === "not_checked" || !f.issuer ? null : {
    issuer: f.issuer, jwks_uri: `${f.issuer}/jwks`, kid: "sample-key-1", alg: "RS256", checked_at: f.last_seen_at,
  },
  sources: [`github.com/example/app@1a2b3c/deploy/ci-${f.id}.env:4`],
  liveness_checked_at: f.last_seen_at,
  dead_at: f.liveness === "dead" ? "2026-12-24T16:14:00Z" : null,
  time_to_dead_seconds: f.liveness === "dead" ? 720 : null,
  permissions: f.liveness === "dead" ? { tier: "high", summary: "It may create pods in its namespace, list pods in its namespace.",
    checks: [{ what: "create pods in its namespace", allowed: true }, { what: "read Secrets in every namespace", allowed: false }] } : null,
  pending: null,
  access: "finder",
}));

export function mockDetail(f: Finding): FindingDetail {
  const dead = f.liveness === "dead";
  return {
    ...f,
    agent_check: f.secret_kind === "jwt" ? "bound_pod" : "client_cert",
    kill_approval: ["live", "possibly_live"].includes(f.liveness) && f.secret_kind === "jwt" ? { can_approve: true, approved_at: null, approved_by: "" } : null,
    kill_plan: f.liveness === "live_unrevocable" ? [
      { do: "Kubernetes cannot revoke a client certificate, and system:masters skips every permission check, so removing bindings does not help.", confirm: "none" },
      { do: "Replace the cluster's CA. Every certificate from the old CA stops working.", confirm: "public" },
    ] : [
      { do: "Delete the pod it is bound to. Its controller starts a new one with a new token, and the leaked one stops working within about 10 seconds.", confirm: "agent" },
      { do: "Or rotate the cluster's service account signing key: every token signed by the old key stops working.", confirm: "public" },
      { do: "Remove it from where it was published, including the git history.", confirm: "none" },
    ],
    events: [
      { kind: "found", liveness_from: "", liveness_to: "possibly_live", detail: `Found at ${f.sources[0]}.`, ledger_hash: "4f0c".repeat(16), created_at: f.created_at },
      ...(dead ? [{ kind: "killed", liveness_from: "possibly_live", liveness_to: "dead", detail: f.liveness_reasons[0], ledger_hash: "9a1e".repeat(16), created_at: "2026-12-24T16:14:00Z" }] : []),
    ],
    certificate: dead ? { public_id: "sample-certificate", created_at: "2026-12-24T16:14:00Z", revoked_at: null, revoked_reason: "" } : null,
    disclosure_targets: [],
    disclosed_to: [],
  };
}

export const mockMetrics: Metrics = { total: 4, by_liveness: { possibly_live: 1, live_unrevocable: 1, dead: 1, invalid: 1 },
  alive: 2, killed: 1, median_time_to_dead_seconds: 720 };

export const mockCertificate: Certificate = {
  public_id: "sample-certificate",
  statement: {
    _type: "urn:kubeproof:death-certificate:v1",
    subject: { fingerprint: mockFindings[2].fingerprint, fingerprint_kind: "sha256", credential_type: "sa_token", secret_kind: "jwt",
      issuer: mockFindings[2].issuer, cluster: mockFindings[2].cluster },
    verdict: "dead", proven_by: "owner", reasons: mockFindings[2].liveness_reasons,
    evidence: { kind: "agent" }, first_seen: mockFindings[2].created_at, dead_at: "2026-12-24T16:14:00Z", time_to_dead_seconds: 720,
    ledger: { seq: 2, entry_hash: "9a1e".repeat(16), prev_hash: "4f0c".repeat(16) }, signed_by: "sample", logged_in_with_the_credential: false,
  },
  envelope: { payloadType: "application/vnd.kubeproof.certificate+json", payload: "", signatures: [] },
  payload_type: "application/vnd.kubeproof.certificate+json",
  server_key: { keyid: "sample", algorithm: "ed25519", public_key: "" },
  revoked_at: null, revoked_reason: "",
};

export const mockSamples: Sample[] = [
  { id: "admin-kubeconfig", title: "Admin kubeconfig", shows: "A client certificate in system:masters.", credential: "sample" },
  { id: "eks-cli-kubeconfig", title: "kubeconfig from the aws CLI", shows: "No secret inside.", credential: "sample" },
];

export const mockRegistry: Registration[] = [
  { id: 1, owner_name: "Example Shop", contact: "security@example.com", method: "token",
    issuer: "https://container.googleapis.com/v1/projects/demo-shop-test/locations/asia-south1/clusters/staging-1",
    ca_fingerprint: null, kill_policy: "report", created_at: "2026-12-25T09:00:00Z",
    agents: [{ id: 1, name: "staging-agent", key_id: "3e150c1b504731e0710b41f5d728abbe", version: "0.1.0", can_kill: true,
      created_at: "2026-12-25T09:05:00Z", last_seen_at: "2026-12-25T09:30:00Z", revoked_at: null }] },
];

export function mockReport(f: Finding) {
  return [
    "Subject: Exposed Kubernetes credential (sample report)",
    "",
    `Credential type: ${f.type}`,
    `Fingerprint: ${f.fingerprint.slice(0, 16)}`,
    `Cluster: ${f.cluster ? [f.cluster.provider, f.cluster.name, f.cluster.location].filter(Boolean).join(", ") : (f.server ?? "unknown")}`,
    ...f.owners.map((o) => `Likely owner: ${o.name} (${o.confidence}). Evidence: ${o.evidence.join("; ")}`),
    `Signature: ${f.signature}`,
    "",
    `Is it still alive? ${f.liveness.replace("_", " ").toUpperCase()}`,
    ...f.liveness_reasons.map((r) => `  - ${r}`),
    "",
    "How to kill it:",
    "  1. Delete the pod it is bound to (your KubeProof agent confirms this)",
    "  2. Or rotate the signing key (KubeProof confirms this from outside)",
    "",
    "We never logged in with this credential.",
  ].join("\n");
}
