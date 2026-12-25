Base URL: http://localhost:8000/api

POST /analyze/          body: {"credential": "<token or kubeconfig text>",
                               "server_cert": "<optional PEM sample>"}
GET  /findings/         returns a list of findings, newest first (200 at most)
GET  /findings/{id}/    returns one finding
PATCH /findings/{id}/   body: {"resolution": "open" | "reported" | "rotated"}
GET  /findings/{id}/report/   returns {"text": "..."}
Errors: {"error": "message"} with HTTP 400 (bad input), 404 (no such finding)
or 429 (too many requests: 60 analyses a minute)

Analyzing the same credential again updates its finding and raises times_seen.

Finding:
{
  "id": 1,
  "type": "sa_token" | "kubeconfig",
  "fingerprint": "9f2c41...",
  "issuer": "https://..." | null,
  "server": "https://..." | null,
  "cluster": {"provider": "GKE", "project": "demo-shop-test",
              "location": "asia-south1", "name": "staging-1"} | null,
  "expires_at": "2026-12-28T12:00:00Z" | null,
  "signature": "verified" | "failed" | "not_checked",
  "ca_match": "matched" | "no_match" | "not_checked",
  "status": "possibly_live" | "expired" | "unknown",
  "owners": [{"name": "Example Org", "confidence": "low" | "medium" | "high",
              "evidence": ["..."]}],
  "identity": {"kind": "service_account" | "user", "name": "deployer",
               "namespace": "kube-system", "groups": []} | null,
  "risk": "low" | "medium" | "high" | "critical",
  "risk_reasons": ["..."],
  "resolution": "open" | "reported" | "rotated",
  "times_seen": 1,
  "created_at": "2026-12-25T10:00:00Z",
  "last_seen_at": "2026-12-25T10:00:00Z"
}

identity is what the credential claims about itself. It is not proof.

The credential itself is never stored or returned.
