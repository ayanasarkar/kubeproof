# Threat model

KubeProof handles other people's leaked credentials and can, if allowed, delete objects in a
cluster. This is what could go wrong and what stops it. STRIDE, per component.

## Assets

1. Leaked credentials passed to `/analyze/` (they must never be stored, logged or used).
2. Owners' contacts and which clusters they own.
3. The power to make an agent delete something.
4. The trust in a death certificate.
5. Each workspace's findings.

## What we assume

- The owner's cluster and its API server are honest about their own state.
- TLS and the providers' public key pages (GKE, EKS, AKS) are not compromised.
- The server's Ed25519 signing key stays secret (set `KUBEPROOF_SIGNING_KEY`; see DEPLOY.md).

## Threats

### The website and API

| Threat | Example | What stops it |
|---|---|---|
| Spoofing | Use someone's session from another site | SameSite=Lax cookie, and every cookie-authenticated write must have the site's own `Origin` |
| Spoofing | A stolen scanner key reads findings | Scanner keys can only send; reading needs a person. Only the key's SHA-256 is stored |
| Tampering | Edit history to hide a slow response | Per-workspace hash-chained ledger; `/ledger/verify/` recomputes it |
| Repudiation | "We killed it hours ago" | Each event's ledger hash is on the timeline; agent observations are signed by the agent |
| Info disclosure | Read another team's findings | Every query is scoped to the caller's workspace; tests cover cross-workspace reads |
| Info disclosure | Harvest owners' contacts with made-up tokens | A contact is shown only with proof the credential came from that cluster: verified signature, cert signed by its CA, or live CA match |
| Info disclosure | Guess a leaked static token from its fingerprint | Guessable secrets get a keyed (HMAC) fingerprint |
| Info disclosure | Script injection steals the session | Strict CSP (no inline script), `X-Frame-Options: DENY`, React escaping |
| DoS | Flood analyze or the agent API | Per-caller rate limits, shared across workers through the database cache |
| Elevation | SSRF through the issuer URL | Keys are fetched only from exact GKE, EKS and AKS issuer patterns, with no redirects; API servers only if on `ALLOWED_TEST_HOSTS` |

### Liveness and certificates

| Threat | Example | What stops it |
|---|---|---|
| A false "dead" | A provider outage makes the JWKS fetch fail | Errors give `unknown`. A public sign must be seen twice, `DEAD_CONFIRM_SECONDS` apart |
| A false "dead" | The agent deleted the pod, but kube-apiserver still accepts the token from its 10-second login cache | The owner's agent must see it dead twice, `OWNER_DEAD_CONFIRM_SECONDS` (15) apart. Found and checked against a real API server (`e2e/`) |
| A false "dead" | The cluster rotated its key, but the old one is still trusted during the overlap | The key must be absent on both checks. Owners with an agent get the agent's verdict, which overrides the public one |
| A false "dead" | An attacker who can edit a cluster's JWKS removes the key to get a certificate, then restores it | Only the owner can edit their JWKS. If the owner's agent later sees it alive, the certificate is withdrawn, and `verify` fails for withdrawn certificates |
| A forged certificate | Someone makes their own "dead" certificate | DSSE, Ed25519; the public key is at `/keys/`; the agent's own signature is inside |
| Replay | Resubmit an old "dead" attestation for a later finding | Every attestation carries a `check_id` (HMAC of agent, finding and kind, valid one hour) and a time within five minutes |

### The agent

| Threat | Example | What stops it |
|---|---|---|
| Spoofing | Someone enrolls their own agent for your cluster | Enrollment codes are made only by the cluster's owner in their workspace, used once, valid one hour |
| Spoofing | Replay a signed agent request | Timestamp within five minutes, single-use nonce, body hash in the signature |
| Tampering | A KubeProof server (or attacker in it) tells the agent to delete things | See below |
| Info disclosure | The agent leaks a Secret's token to KubeProof | It compares `SHA-256(salt ‖ token)` locally and sends only "same" or "different" |
| Elevation | Path injection in a name (`../`) | Every name is validated as a DNS name before it goes in a path |
| Elevation | A compromised agent pod | Read-only by default; non-root, read-only filesystem, no capabilities, seccomp; delete rights only with the add-on |

#### If the KubeProof server is fully compromised

This is the most important case for an owner deciding to install the agent.

- Without `kill-addon.yaml` and `-allow-kill`, the agent cannot change anything. The worst an
  attacker gets is the answers to the agent's questions: whether some objects exist, and what some
  identities may do.
- With kills on, the attacker can make the agent delete only an object whose **exact UID or token
  hash** it already knows: a pod a controller will restart, a token Secret no pod uses, or a bootstrap
  token, and at most
  10 an hour. It cannot delete a service account, a node, a namespace or anything without a UID
  precondition. An attacker who knows those UIDs most likely already has access to the cluster.
- `-allow-kill` is off by default and must be set on the agent, inside the cluster, by the owner.
  It cannot be switched on from KubeProof.

## What is not covered yet

- **Key management.** The server key is an environment variable. A KMS or HSM, and key rotation with
  the old key still published for old certificates, come next.
- **Transparency.** The ledger proves a workspace's history was not edited, but KubeProof itself
  could keep two versions. Publishing ledger heads to a public log (e.g. Sigstore Rekor) would fix that.
- **Agent supply chain.** Release images are signed with cosign (keyless, from GitHub Actions) and carry
  an SBOM and provenance. Next: reproducible builds, and a policy that clusters only run signed images.
- **Penetration test.** None yet. Every change runs `go vet`, the race detector, the agent's 22 decision
  scenarios and 106 backend tests, but that is not an outside review.
