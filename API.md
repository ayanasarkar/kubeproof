Base URL: http://localhost:8000/api (or /api through the Vite proxy)

Sign-in: SSOJet's official SDK, off while the SSOJET_* settings are empty. When on:
GET  /auth/login?returnTo=/findings   starts the SSOJet login
GET  /auth/callback                   SSOJet returns here, and the session cookie is set
POST /auth/logout                     only from the site's own address
GET  /auth/session      returns {"enabled": true | false, "user": "email or id" | null}
The session is an encrypted httpOnly cookie, so the site and the API must share one
address (the Vite proxy does this locally, see DEPLOY.md for a server).
Reading findings and the registry need sign-in (401 otherwise). POST /analyze/ and
GET /samples/ stay open, so the scanner on your own computer works without signing in.
Everyone signed in sees the same findings: it is the team's list. A registered cluster
is listed and removed only by the person who registered it.

POST /analyze/          body: {"credential": "<token, EKS token or kubeconfig text>",
                               "server_cert": "<optional PEM sample>",
                               "source": "<optional: where it was found, e.g. repo/file:line>"}
GET  /findings/         returns a list of findings, newest first (200 at most)
GET  /findings/{id}/    returns one finding
PATCH /findings/{id}/   body: {"resolution": "open" | "reported" | "rotated"}
GET  /findings/{id}/report/   returns {"text": "..."}
GET  /health/           returns {"ok": true}, for the host's health check
GET  /samples/          returns [{"id", "title", "shows", "credential"}]: safe demo credentials
POST /registry/challenge/     returns {"nonce", "audience": "kubeproof:<nonce>", "expires_at"}
GET  /registry/         returns your registered clusters
POST /registry/         body: {"owner_name", "contact" (email or https link), "nonce",
                               "method": "token" | "certificate", "proof",
                               "ca_certificate" (certificate method only)}
DELETE /registry/{id}/

Errors: {"error": "message"} with HTTP 400 (bad input), 401 (sign in first),
404 (no such finding) or 429 (too many requests: 60 analyses, 20 registry calls a minute)

Analyzing the same credential again updates its finding, raises times_seen and adds
the new source. The same secret is one finding even in two different files: a token on
its own and inside a kubeconfig, or the same kubeconfig laid out differently.

Finding:
{
  "id": 1,
  "type": "sa_token" | "kubeconfig" | "eks_token",
  "fingerprint": "9f2c41...",   SHA-256 of the secret itself (the token or client key)
  "issuer": "https://..." | null,
  "server": "https://..." | null,
  "cluster": {"provider": "GKE", "project": "demo-shop-test",
              "location": "asia-south1", "name": "staging-1"} | null,
  "expires_at": "2026-12-28T12:00:00Z" | null,
  "signature": "verified" | "failed" | "not_checked",
  "ca_match": "matched" | "no_match" | "not_checked",
  "status": "possibly_live" | "expired" | "unknown",
  "owners": [{"name": "Example Org", "confidence": "low" | "medium" | "high",
              "evidence": ["..."], "contact": "only for registered owners"}],
  "identity": {"kind": "service_account" | "user", "name": "deployer",
               "namespace": "kube-system", "groups": []} | null,
  "risk": "low" | "medium" | "high" | "critical",
  "risk_reasons": ["..."],
  "limits": ["what could not be checked, and why"],
  "proof": {"issuer", "jwks_uri", "kid", "alg", "checked_at"} | null,
  "sources": ["github.com/acme/app@1a2b/deploy/ci.env:4"],
  "resolution": "open" | "reported" | "rotated",
  "times_seen": 1,
  "created_at": "2026-12-25T10:00:00Z",
  "last_seen_at": "2026-12-25T10:00:00Z"
}

identity and cluster details read from names in a file are what the credential claims
about itself. They are not proof; limits says so when it matters.

The credential itself is never stored or returned.

n8n alert (POST to N8N_WEBHOOK_URL when a finding first becomes high or critical,
with header X-KubeProof-Secret when N8N_WEBHOOK_SECRET is set). Never contains the
credential or its fingerprint:
{"event": "finding.urgent", "id", "risk", "risk_reasons", "status", "type", "cluster",
 "owners": [{"name", "confidence", "contact"}], "sources", "url"}
