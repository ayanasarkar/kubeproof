# KubeProof API

Base URL: `https://<your KubeProof>/api` (locally `http://localhost:8000/api`, or `/api` through the Vite proxy).
Every body is JSON. Errors are `{"error": "message"}`.

## Who is calling

| Caller | How | May |
|---|---|---|
| A person | SSOJet session cookie (`/auth/login`) | everything in their workspace |
| The scanner, CI | `Authorization: Bearer kp_...` (a workspace key from Settings) | `POST /analyze/` only, into its workspace |
| An agent | Ed25519-signed requests (see "Agent protocol") | `/agent/*` only, for its own cluster |
| Anyone | nothing | `/certificates/{id}/`, `/keys/`, `/health/`, `/samples/` |

Without SSOJet configured (local use), every request belongs to one local workspace.

Each person gets their own workspace on first sign-in. A workspace sees its own findings and those
that another workspace sent to it (a disclosure). A signed-in browser may change things only from the
site's own address: a write whose `Origin` is another site gets 403.

Sign-in routes: `GET /auth/login?returnTo=/findings`, `GET /auth/callback`, `POST /auth/logout`,
`GET /auth/session` (returns `{"enabled": bool, "user": "..." | null}`).

## Findings

```
POST  /analyze/                  {"credential", "server_cert"?, "source"?}  -> finding (201 new, 200 seen before)
GET   /findings/                 newest first, at most 200
GET   /findings/{id}/            finding with events, kill_plan, certificate, disclosure targets
PATCH /findings/{id}/            {"resolution": "open" | "reported" | "rotated"}
GET   /findings/{id}/report/     {"text": "..."}: a disclosure report to send
POST  /findings/{id}/recheck/    re-checks public signs now, and asks the owner's agent to check again
POST  /findings/{id}/approve-kill/  the cluster's owner lets their agent kill this one credential, within the hour
POST  /findings/{id}/disclose/   {"cluster_id"}: sends it to that cluster's registered owner
GET   /metrics/                  {"total", "by_liveness", "alive", "killed", "median_time_to_dead_seconds"}
GET   /ledger/verify/            {"ok", "length", "head", "broken_at"}: recomputes the hash chain
```

`credential` is a service account token, an EKS token or kubeconfig text. The credential itself is
never stored or returned. Analyzing the same secret again updates its finding: `times_seen` goes up
and the new source is added. The same secret is one finding, even in two files.

### Finding

```jsonc
{
  "id": 1,
  "type": "sa_token" | "kubeconfig" | "eks_token",
  "secret_kind": "bound_token" | "legacy_token" | "bootstrap_token" | "client_cert" | "static_token" | ...,
  "fingerprint": "9f2c41...",          // SHA-256 of the secret; keyed (HMAC) for guessable secrets
  "fingerprint_kind": "sha256" | "keyed",
  "issuer": "https://..." | null,
  "server": "https://..." | null,
  "cluster": {"provider": "GKE", "project": "...", "location": "...", "name": "..."} | null,
  "expires_at": "..." | null,
  "signature": "verified" | "failed" | "not_checked",
  "ca_match": "matched" | "no_match" | "not_checked",
  "status": "possibly_live" | "expired" | "unknown",

  // Is it still alive? Never "dead" without proof.
  "liveness": "live" | "live_unrevocable" | "possibly_live" | "defanged" | "dead"
              | "unknown" | "invalid" | "no_secret",
  "liveness_source": "owner" | "public" | "time" | "analysis",
  "liveness_reasons": ["..."],
  "liveness_checked_at": "..." | null,
  "dead_at": "..." | null,
  "time_to_dead_seconds": 600 | null,
  "pending": "A sign of death was seen once; it counts after a second check." | null,
  "permissions": {"tier": "admin" | "high" | "medium" | "low" | "none", "summary", "checks": [{"what", "allowed"}]} | null,

  "owners": [{"name", "confidence": "low" | "medium" | "high", "evidence": [...], "contact"?, "registered_cluster"?}],
  "identity": {"kind": "service_account" | "user", "name", "namespace", "groups"} | null,
  "risk": "low" | "medium" | "high" | "critical",
  "risk_reasons": ["..."],
  "limits": ["what could not be checked, and why"],
  "proof": {"issuer", "jwks_uri", "kid", "alg", "checked_at"} | null,
  "sources": ["github.com/acme/app@1a2b/deploy/ci.env:4"],
  "resolution": "open" | "reported" | "rotated",
  "access": "finder" | "owner",        // "owner": another workspace sent it to you
  "times_seen": 1, "created_at": "...", "last_seen_at": "..."
}
```

`GET /findings/{id}/` adds:

- `events`: the timeline (`found`, `reanalyzed`, `rechecked`, `killed`, `agent_report`, `kill_refused`, `agent_checked`,
  `disclosed`, `resolution`), each with its ledger hash.
- `kill_plan`: steps to kill it. Each has `confirm` set to `agent`, `public`, `time` or `none`, saying how its success can be seen.
- `certificate`: `{"public_id", "revoked_at"}` once it is proven dead.
- `disclosure_targets`: registered clusters it may be sent to.
- `disclosed_to`: who it was sent to.
- `agent_check`: the check an agent would run, or null.
- `kill_approval`: for the cluster's owner when its policy is `approve`: `{"can_approve", "approved_at", "approved_by"}`, else null.

An owner's contact is shown only when there is proof the credential came from their cluster: a
verified signature, a certificate signed by their CA, or a live CA match.

### Liveness, in short

| Value | Means |
|---|---|
| `live` | The owner's agent confirmed it works |
| `live_unrevocable` | A working admin client certificate: only replacing the CA kills it |
| `possibly_live` | Proven real, nothing says it was killed |
| `defanged` | Still accepted by the cluster, but no role is bound to it |
| `dead` | Proven dead by the owner's agent or by a public sign seen twice, or expired |
| `unknown` | Could not be checked (provider error, no permission) |
| `invalid` | It never worked: forged or wrong signature |
| `no_secret` | Nothing secret in it |

Public signs of death: the token's key removed from the issuer's public keys, the issuer gone
(404 or 410), the API server's certificate no longer from the leaked CA, or expiry. A provider error
is never a sign of death.

## Clusters and agents

```
POST   /registry/challenge/                      {"nonce", "audience": "kubeproof:<nonce>", "expires_at"}
GET    /registry/                                your clusters, with their agents and kill_policy
POST   /registry/                                {"owner_name", "contact", "nonce", "method": "token" | "certificate",
                                                  "proof", "ca_certificate"?}
PATCH  /registry/{id}/                           {"kill_policy": "report" | "approve" | "kill_safe"}
DELETE /registry/{id}/
POST   /registry/{id}/agents/enrollment/         {"code": "kpe_...", "expires_at", "server", "command"}
DELETE /registry/{id}/agents/{agent_id}/         removes the agent: its signature stops working at once
```

A registration proves control without giving KubeProof a working key: either a token minted with
the one-time audience `kubeproof:<nonce>`, which is checked against the cluster's public keys, or a
certificate signed by the cluster's CA, with the CA certificate.

An enrollment code works once, for one hour. Only its hash is kept.

## Workspace and scanner keys

```
GET    /workspace/              {"id", "name", "role", "via"}
GET    /workspace/keys/         active keys: {"id", "name", "prefix", "created_by", "created_at", "last_used_at"}
POST   /workspace/keys/         {"name"} -> the same, plus "key": shown once, only its hash is kept
DELETE /workspace/keys/{id}/
```

A key may send findings, never read them.

## Certificates (public)

```
GET /certificates/{public_id}/   {"public_id", "statement", "envelope", "payload_type", "server_key",
                                  "revoked_at", "revoked_reason", "how_to_verify"}
GET /keys/                       {"keys": [{"keyid", "algorithm": "ed25519", "public_key"}]}
```

The envelope is DSSE: `payload` is base64 of the statement, and `signatures[0].sig` is an Ed25519
signature over `PAE(payloadType, payload)` with the server key. Payload type
`application/vnd.kubeproof.certificate+json`. When the owner's agent proved the death, the
statement carries the agent's own signed attestation and its public key, so both can be checked.
`kubeproof-agent verify -server <url> certificate.json` checks both, and fails if the certificate
was withdrawn. A certificate is withdrawn when the owner's cluster later shows the credential alive.

## Agent protocol

The agent makes its own Ed25519 key, enrolls once with a code, then polls.

```
POST /agent/enroll/   {"code", "public_key" (base64), "name", "version", "can_kill"}
                      -> 201 {"agent_id", "poll_seconds", "cluster", "server_key"}
GET  /agent/work/     -> {"checks": [...], "poll_seconds", "kill_policy"}
POST /agent/report/   {"envelope": <DSSE envelope of an attestation>}
                      -> {"liveness", "pending": "<why it is not dead yet>" | null, "certificate": "<public_id>" | null}
```

Every `/agent/work/` and `/agent/report/` request is signed:

```
X-KubeProof-Agent:     <agent_id>
X-KubeProof-Timestamp: <unix seconds>          must be within 5 minutes of the server's clock
X-KubeProof-Nonce:     <random, 16+ chars>      each used once
X-KubeProof-Signature: base64(Ed25519(message))

message = "KUBEPROOF-AGENT-V1\n" + METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + hex(sha256(body))
```

A check carries `check_id`, valid for one hour (HMAC over agent, finding and kind), `finding_id`,
`kind` (`bound_pod`, `bound_secret`, `bound_node`, `service_account`, `legacy_secret`, `bootstrap`,
`client_cert`), what to look up (namespace, names, UIDs), a `salt` and `hash` where a stored token
must be compared, and `kill_allowed`.

The attestation (payload type `application/vnd.kubeproof.attestation+json`):

```jsonc
{"v": 1, "check_id", "finding_id", "kind", "at": "<RFC 3339>",
 "verdict": "dead" | "defanged" | "alive" | "unknown",
 "action": "none" | "killed" | "kill_refused",
 "reason": "what the agent saw, in a sentence",
 "permissions": {"tier", "summary", "checks"}?, "impact": {"pods", "safe", "why"}?}
```

An agent's "dead" counts only when a second report, at least `OWNER_DEAD_CONFIRM_SECONDS` (15) after
the first, says the same: kube-apiserver keeps accepting a just-deleted pod's or service account's token
for about 10 seconds, from its login cache. Until then the response carries `pending`, and the next
`/agent/work/` asks for the confirming check as soon as the window has passed.

`kill_allowed` in a check is true only when the agent enrolled with `-allow-kill` and the cluster's policy
is `kill_safe`, or it is `approve` and a person approved this finding within the hour.

`testdata/dsse-vector.json` is a fixed key, payload and signature that the Go and Python tests both
check, so the two sides cannot drift apart.

## Alerts (n8n)

`POST` to `N8N_WEBHOOK_URL`, with header `X-KubeProof-Secret` when `N8N_WEBHOOK_SECRET` is set. Never
contains the credential or its fingerprint.

```jsonc
{"event": "finding.urgent"            // first became high or critical
        | "finding.dead"              // proven dead
        | "finding.live"              // the owner's cluster confirms it works
        | "finding.live_unrevocable", // a working admin certificate
 "id", "risk", "risk_reasons", "status", "liveness", "liveness_reasons", "time_to_dead_seconds",
 "type", "cluster", "owners": [{"name", "confidence", "contact"}], "sources", "url"}
```

## Limits and status codes

`400` bad input, `401` sign in first or bad agent signature, `403` not allowed (a scanner key
reading, or a write from another site), `404` not found, `429` too many requests. Rates per minute:
analyze 60, registry 20, recheck 30, disclose 10, keys 20, enroll 10, agent 240, anything else 300.
