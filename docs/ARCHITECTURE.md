# Architecture

```
  finder's side                         KubeProof (Django + Postgres)                    owner's side
 ───────────────                ───────────────────────────────────────────────        ──────────────
  kubeproof-scan ── analyze ──►  parser ─► verify ─► registry ─► scoring           ┌─ kubeproof-agent
  (CI, laptop)      (Bearer kp_)   offline   public    who owns    risk              │   (in the cluster)
                                             keys      it?                          │
  website ───────── session ──►  findings ─► liveness ◄── recheck worker            │   GET /agent/work
  (React)           (SSOJet)        │           │        (public signs, twice)      │   POST /agent/report
                                    │           ▼                                   │   (Ed25519 signed)
                                    │     lifecycle ─► ledger (hash chain)  ◄───────┘
                                    │           │
                                    ▼           ▼
                                 notify      certificates (DSSE, Ed25519) ──► public page + verify CLI
                                 (n8n → Discord)
```

## Components

| Part | Code | Job |
|---|---|---|
| Scanner | `scanner/` (Go, stdlib) | Finds tokens and kubeconfigs in files, also in base64 and nested YAML. Fails CI. Can send findings with a workspace key |
| Parser | `backend/findings/parser.py` | Reads a credential offline: type, claims, bound objects, CA, client cert serial |
| Verify | `backend/findings/verify.py` | Fetches public keys only from exact GKE, EKS and AKS issuer addresses; no redirects; checks the signature |
| Registry | `backend/findings/registry.py` | Owners prove control of a cluster (one-time audience token, or a cert signed by their CA). Matches findings to clusters |
| Liveness | `backend/findings/liveness.py` | The states, how they merge, public re-checks, which agent check fits, the kill plan |
| Lifecycle | `backend/findings/lifecycle.py` | Every change of state goes through here: ledger entry, timeline event, certificate, alert |
| Ledger | `backend/findings/ledger.py` | Per-workspace hash chain: `entry_hash = SHA-256(prev \n seq \n kind \n canonical(body))` |
| Certificates | `backend/findings/certificates.py`, `signing.py` | DSSE envelopes signed with the server's Ed25519 key |
| Agent API | `backend/findings/agentapi.py` | Enrollment, signed polling, signed attestations |
| Agent | `agent/` (Go, stdlib) | Checks inside the owner's cluster, kills only when all three locks are open |
| Website | `frontend/` | Findings, the finding page, clusters and agents, settings, public certificate page |
| Alerts | `backend/findings/notify.py`, `n8n/` | Urgent, dead, live, live-unrevocable events to Discord |

## Data model

```
Workspace ─┬─ Membership (account, role)
           ├─ ApiKey (prefix, sha256 only)
           ├─ LedgerEntry (seq, kind, body, prev_hash, entry_hash)
           ├─ RegisteredCluster (issuer | ca_fingerprint, contact, kill_policy)
           │     ├─ Agent (Ed25519 public key, can_kill, last_seen, revoked_at)
           │     └─ AgentEnrollment (code hash, one hour, single use)
           └─ Finding (fingerprint unique per workspace, claims, liveness, permissions, match_salt/hash)
                 ├─ FindingEvent (timeline, with ledger hash)
                 ├─ Attestation (the agent's DSSE envelope, verdict, action)
                 ├─ DeathCertificate (public_id, envelope, revoked_at)
                 └─ Disclosure (to a cluster in another workspace)
```

The credential itself is never stored. What is stored for matching:

- the **fingerprint**: SHA-256 of the secret, or HMAC with the server key for guessable secrets;
- the **match hash**: SHA-256(salt ‖ secret) with a random salt per finding, so the agent can
  compare a token kept in a Secret without KubeProof ever sending it the token.

## The liveness state machine

```
             analyze                      public sign seen twice / owner's agent: dead / expiry
   ┌─────► possibly_live ───────────────────────────────────────────────────────────► dead ──► certificate
   │            │  ▲                                                                   │
   │   agent:   │  │ agent: unknown                                                    │ owner's agent:
   │   alive    ▼  │                                                                   │ alive again
   │         live / live_unrevocable / defanged ◄──────────────────────────────────────┘ (certificate withdrawn)
   │
   └── invalid (bad signature), no_secret (nothing to steal), unknown (could not check)
```

Rules, in `liveness.merge`:

1. A new "dead" wins, but only with evidence: the owner's agent seeing it twice, at least
   `OWNER_DEAD_CONFIRM_SECONDS` (15) apart, a public sign seen on two checks at
   least `DEAD_CONFIRM_SECONDS` apart, or expiry.
2. An owner's verdict is not overwritten by a weaker public observation.
3. A provider error, a timeout or a missing permission gives `unknown`, never `dead`.

## Public signs of death

| Sign | Applies to | Why it means dead |
|---|---|---|
| Key ID removed from the issuer's JWKS | signed tokens | The cluster no longer accepts tokens signed by that key |
| Issuer discovery returns 404 or 410 | managed clusters | The cluster was deleted |
| API server's certificate no longer chains to the leaked CA | kubeconfigs, client certs | The CA was replaced, so its client certs are dead |
| `exp` passed | tokens, certs | Expired |

Run by `python manage.py recheck` (a cron job), and by "Check now" on a finding.

## The agent's checks

| Kind | It asks the cluster | Dead when |
|---|---|---|
| `bound_pod`, `bound_secret`, `bound_node` | does the object exist with this UID? | gone, or a new object with another UID |
| `service_account` | does the service account exist with this UID? | gone or replaced |
| `legacy_secret` | does the Secret hold a token with this salted hash? | Secret gone, token different, or marked invalid |
| `bootstrap` | does `kube-system/bootstrap-token-<id>` hold this secret, unexpired? | gone, different or expired |
| `client_cert` | does the cluster's CA still sign this certificate? | **never** called dead by the agent: a cert cannot be revoked, only its CA replaced |

Then, for anything alive, eight SubjectAccessReview probes put the identity in a tier (admin, high,
medium, low, none). With no RoleBinding or ClusterRoleBinding naming it, and not in
`system:masters`, it is `defanged`: still accepted, but able to do nothing.

## Kills

Why the owner's agent must see it twice: `e2e/real_cluster.py` showed that kube-apiserver keeps
accepting a token for about 10 seconds after its pod or service account is deleted (it caches
successful logins), so one sighting right after a kill is not yet proof.

The agent kills only when all three are true: the RBAC add-on is installed, it runs with
`-allow-kill` (and enrolled with it), and the cluster's policy in KubeProof is `kill_safe`, or `approve`
and a person approved this finding within the hour. Then:

1. It kills only four kinds: the pod or Secret a token is bound to, a legacy token's Secret, or a
   bootstrap token. A service account, a node or a certificate is left to the person, with the kill plan.
2. It looks up the object again and re-checks the UID or the salted hash.
3. Impact check: a pod must be owned by a controller (it will be replaced); a token's Secret must not
   be used by any pod. Otherwise it reports `kill_refused` with what depends on it.
4. It deletes with a UID precondition, so it can never delete a different object with the same name.
5. It checks again, and reports what it now sees, signed.

A budget (10 an hour by default) stops a runaway.

## Why the agent polls

The agent only makes outbound https requests. The cluster needs no inbound port, no tunnel and no
credentials of KubeProof's. Removing the agent in KubeProof stops its signature working at once.
