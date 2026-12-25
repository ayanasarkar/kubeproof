// Sample data. Every name and value here is invented.
import type { Finding } from "./api";

const gke = (project: string, name: string) => ({
  issuer: `https://container.googleapis.com/v1/projects/${project}/locations/asia-south1/clusters/${name}`,
  cluster: { provider: "GKE", project, location: "asia-south1", name },
});

export const mockFindings: Finding[] = [
  {
    id: 1, type: "sa_token", fingerprint: "9f2c41d07a5be318".repeat(4), ...gke("demo-shop-test", "staging-1"),
    server: null, expires_at: "2030-01-01T00:00:00Z", signature: "verified", ca_match: "not_checked",
    status: "possibly_live",
    owners: [{ name: "GCP project demo-shop-test", confidence: "medium", evidence: ["Project ID in the token issuer (signature verified)"] }],
    identity: { kind: "service_account", name: "deployer", namespace: "kube-system", groups: [] },
    risk: "high", resolution: "open", times_seen: 2,
    risk_reasons: ["It claims a service account in kube-system, where the powerful accounts live.", "It was proven to belong to a real cluster and has not expired."],
    created_at: "2026-12-25T08:10:00Z", last_seen_at: "2026-12-25T08:10:00Z",
  },
  {
    id: 2, type: "kubeconfig", fingerprint: "411ec9d25e5b6495".repeat(4), issuer: null, cluster: null,
    server: "https://api.example.com:6443", expires_at: "2027-12-25T07:17:36Z", signature: "not_checked",
    ca_match: "matched", status: "possibly_live",
    owners: [{ name: "example.com", confidence: "high", evidence: ["Name api.example.com in the live server certificate", "Server address in the kubeconfig"] }],
    identity: { kind: "user", name: "kubernetes-admin", namespace: "", groups: ["system:masters"] },
    risk: "critical", resolution: "reported", times_seen: 1,
    risk_reasons: ["The client certificate is in the group system:masters, which has full control of a cluster.", "It was proven to belong to a real cluster and has not expired."],
    created_at: "2026-12-25T07:34:00Z", last_seen_at: "2026-12-25T07:34:00Z",
  },
  {
    id: 3, type: "sa_token", fingerprint: "c07a11be93d2f604".repeat(4), ...gke("sample-lab", "old-cluster"),
    server: null, expires_at: "2026-12-20T00:00:00Z", signature: "verified", ca_match: "not_checked",
    status: "expired",
    owners: [{ name: "GCP project sample-lab", confidence: "medium", evidence: ["Project ID in the token issuer (signature verified)"] }],
    identity: { kind: "service_account", name: "ci", namespace: "default", groups: [] },
    risk: "low", resolution: "rotated", times_seen: 1,
    risk_reasons: ["It has expired, so it should no longer work."],
    created_at: "2026-12-24T16:02:00Z", last_seen_at: "2026-12-24T16:02:00Z",
  },
  {
    id: 4, type: "sa_token", fingerprint: "55d18e3fa94c2b70".repeat(4), ...gke("sample-lab", "test-2"),
    server: null, expires_at: "2030-01-01T00:00:00Z", signature: "failed", ca_match: "not_checked",
    status: "unknown",
    owners: [{ name: "GCP project sample-lab", confidence: "low", evidence: ["Project ID in the token issuer (not verified)"] }],
    identity: { kind: "service_account", name: "default", namespace: "default", groups: [] },
    risk: "low", resolution: "open", times_seen: 1,
    risk_reasons: ["The signature does not match the issuer's keys, so it is likely altered or forged."],
    created_at: "2026-12-24T12:45:00Z", last_seen_at: "2026-12-24T12:45:00Z",
  },
];

export function mockReport(f: Finding) {
  return [
    "Subject: Exposed Kubernetes credential (sample report)",
    "",
    `Credential type: ${f.type}`,
    `Fingerprint: ${f.fingerprint.slice(0, 16)}`,
    `Status: ${f.status}`,
    `Cluster: ${f.cluster ? [f.cluster.provider, f.cluster.name, f.cluster.location].filter(Boolean).join(", ") : (f.server ?? "unknown")}`,
    ...f.owners.map((o) => `Likely owner: ${o.name} (${o.confidence}). Evidence: ${o.evidence.join("; ")}`),
    `Signature: ${f.signature}`,
    `CA match: ${f.ca_match}`,
    "",
    "Not checked: whether the credential has been revoked. We did not log in with it.",
    "Fix: rotate the credential and remove it from where it was published.",
  ].join("\n");
}
