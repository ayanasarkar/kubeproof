Base URL: http://localhost:8000/api

POST /analyze/          body: {"credential": "<token or kubeconfig text>",
                               "server_cert": "<optional PEM sample>"}
GET  /findings/         returns a list of findings, newest first
GET  /findings/{id}/    returns one finding
GET  /findings/{id}/report/   returns {"text": "..."}
Errors: HTTP 400 {"error": "message"}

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
  "created_at": "2026-12-25T10:00:00Z"
}

The credential itself is never stored or returned.
