# KubeProof

**The kill switch for leaked Kubernetes credentials.**

A service account token or kubeconfig leaked into a repo, a CI log or a chat. KubeProof proves it is
real, gets it to the cluster's owner, has the owner's own cluster kill it, and signs a certificate
that it is dead. Nobody ever logs in with the credential, not to check it, and not to prove it dead.

![KubeProof landing page](docs/images/landing.png)

## Why ?

Finding leaked secrets is solved. Getting them killed is not.

- 64% of valid secrets leaked in 2022 still worked in 2026 ([GitGuardian, 2026](https://www.gitguardian.com/state-of-secrets-sprawl-report-2026)).
- 81% of leaked keys reported to their owners still worked six months later. What works is the
  *issuer* killing the key: when Google started disabling leaked keys itself, the share left active
  fell from 72% to 11% ([Truffle Security, 2026](https://www.bleepingcomputer.com/news/security/truffle-security-launches-program-to-revoke-14-million-live-secrets/)).
- **Kubernetes has no issuer to ask.** Every cluster is its own issuer, there is no way to revoke a
  client certificate (CIS Kubernetes Benchmark 3.1.1), and the usual way to check a leaked cluster
  key is to log in with it.

So whoever finds one has no safe way to act, and the owner has no way to prove the fix worked.
The research behind this, with every source, is in [docs/PROBLEM.md](docs/PROBLEM.md).

## How it works

```
 kubeproof-scan           KubeProof                                      owner's cluster
 (repo, CI, logs)   ─►  prove it is real ──► route to the owner ──►  kubeproof-agent
                        (public keys, CA)    (registered, proven)    checks UIDs, hashes, RBAC
                              │                                       kills it if allowed
                              ▼                                              │
                        re-check public signs ◄──── signed observation ─────┘
                        (key removed, cluster gone, CA replaced, expiry)
                              │
                              ▼
                     signed death certificate  ── anyone can verify, offline
```

1. **Find.** `kubeproof-scan` searches a folder for tokens and kubeconfigs, also inside base64
   (Kubernetes Secrets, `KUBE_CONFIG_DATA`) and inside other YAML. It fails the build when it finds one.
2. **Prove.** The token's signature is checked against the cluster's public keys (GKE, EKS, AKS), or
   the kubeconfig's CA against the API server's certificate. No login.
3. **Route.** Owners register their clusters by proving control (a token made for a one-time code, or
   a certificate signed by their CA). A finder sends the leak to them through KubeProof.
4. **Kill.** `kubeproof-agent` runs inside the owner's cluster. It asks the cluster whether the pod,
   Secret or service account the token is bound to still exists with the same UID, whether a legacy
   token's Secret still holds exactly this token (by salted hash), and what the identity may do
   (SubjectAccessReview). If the owner allows it, it deletes the one object that keeps the credential
   working, only when nothing depends on it.
5. **Prove it dead.** From outside, KubeProof re-checks public signs, each seen on two checks before it
   counts. When the credential is dead, KubeProof issues a DSSE-signed certificate carrying the agent's
   own signed observation, and records it in a hash-chained ledger.

![A finding](docs/images/finding.png)

## What is different

- **It never uses the credential.** Not to check it, not to kill it, not to prove it dead.
- **It never calls a live credential dead.** Provider errors and missing permissions give "unknown".
  Every sign of death must be seen twice: public signs `DEAD_CONFIRM_SECONDS` apart, and the owner's
  agent at least 15 seconds apart, because the real API server keeps accepting a just-deleted pod's
  token for about 10 seconds (our real-cluster test found this). The owner's cluster can overrule a
  public verdict, and the certificate is then withdrawn.
- **The agent is small, open and careful.** Standard library Go only. Read-only by default. A kill
  needs three locks open (an RBAC add-on, `-allow-kill`, and the owner's policy: kill when safe, or
  ask a person before each kill), is pinned to the exact object by UID or hash, refuses bare pods and
  Secrets still in use, and stops at 10 an hour.
- **Proof anyone can check.** Death certificates are DSSE envelopes signed with Ed25519, verified in the
  browser or with `kubeproof-agent verify`, without trusting KubeProof.
- **It says what it could not check.** Every finding lists its limits.

## Results

**Against a real Kubernetes API server** ([e2e/RESULTS.md](e2e/RESULTS.md), run in CI on Kubernetes
1.30, 1.32 and 1.33): real tokens, RBAC, access reviews and deletions, with the agent limited to the
rights in `deploy/agent/`. Each verdict is compared with what the API server itself does with the
leaked token.

| | Result |
|---|---|
| KubeProof's verdict agrees with the API server | **24 of 24** |
| Live credentials called dead | **0** |
| Kills the agent refused because the kill add-on was missing, or a bare pod would break | **every one** |
| Death certificates valid offline, tampered copies rejected | **2 of 2** |

**Every decision, simulated** ([EVALUATION.md](EVALUATION.md), `python manage.py evaluate`, in CI):

| | Result |
|---|---|
| Credential types, each given the expected verdict | **21 of 21** |
| Public re-check scenarios (key removed, cluster deleted, provider errors, flapping) | **8 of 8** |
| Agent decisions inside a simulated cluster (UIDs, hashes, permissions, kills) | **22 of 22** |
| Live credentials called dead, across all of them | **0** |
| Network connections while analyzing | **0** |
| Leaks found by the scanner, hidden the way real leaks are | **4 of 4** |

The real-API test has no kubelet or controller manager (pods never start), and none of this has run
on a customer's production cluster yet. What is still unproven is in [docs/LIMITS.md](docs/LIMITS.md).

## Try it on a laptop (no cluster needed)

You need Python 3.12+, Node 22+ and Go 1.22+.

```bash
# backend
cd backend && python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt && python manage.py migrate
python manage.py make_demo --out ../demo        # a pretend cluster's keys and a "leaked" token
# start it with the three settings make_demo printed, e.g.:
LOCAL_JWKS_FILE=../demo/jwks.json LOCAL_JWKS_ISSUER=https://kubernetes.default.svc.cluster.local \
  DEAD_CONFIRM_SECONDS=30 python manage.py runserver

# website, in a second terminal
cd frontend && cp .env.example .env && npm install && npm run dev   # http://localhost:5173
```

Then follow [DEMO.md](DEMO.md): register the demo cluster, enroll an agent, scan `demo/ci`, run
`kubeproof-agent demo-cluster`, and watch the finding go from *possibly live* to *dead* with a
certificate. That is the whole loop in about three minutes.

## Use it for real

- **In any repository's CI**, with findings in GitHub's Security tab:

  ```yaml
  permissions: {contents: read, security-events: write}
  steps:
    - uses: actions/checkout@v4
    - uses: ayanasarkar/kubeproof@v0.2.0
      id: kubeproof
      with: {fail-on-findings: "false"}
    - uses: github/codeql-action/upload-sarif@v3
      with: {sarif_file: kubeproof.sarif, category: kubeproof}
    - if: steps.kubeproof.outputs.found == 'true'
      run: exit 1
  ```
- **The scanner anywhere:** `kubeproof-scan -json .` exits 1 when it finds a credential; `-sarif FILE`
  writes SARIF 2.1.0. `-send -allow-remote -api https://<your KubeProof>/api` with a workspace key
  (`KUBEPROOF_API_KEY`) sends findings to your workspace over https. Signed binaries for Linux, macOS
  and Windows are on the Releases page.
- **Agent in your cluster:** see [deploy/agent/README.md](deploy/agent/README.md).
- **The service:** one container ([Dockerfile](Dockerfile)), Postgres, SSOJet sign-in. See [DEPLOY.md](DEPLOY.md).

## Security

- The credential is never stored or returned. Long random secrets get a SHA-256 fingerprint;
  guessable ones (static tokens, passwords) a keyed one, so they cannot be guessed back from it.
- Public keys are fetched only from exact GKE, EKS and AKS issuer addresses, with no redirects; a
  token pointing at a metadata address is never contacted. API servers are contacted only if on your allow list.
- Workspaces isolate teams. Scanner keys can send findings but never read them; only their hash is kept.
- Agents sign every request (Ed25519, timestamp, single-use nonce) and every observation (DSSE).
- A signed-in browser can only change things from the site itself (SameSite cookie plus an Origin check).
  Strict Content-Security-Policy, no framing, HSTS in production.
- An owner's contact is shown only with proof that the credential came from their cluster, so a
  made-up token cannot harvest contacts.

The full threat model is [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Repository

| Folder | What |
|---|---|
| `backend/` | Django REST API: parsing, signature checks, liveness, agents, certificates, ledger, workspaces |
| `scanner/` | `kubeproof-scan`, the Go scanner |
| `agent/` | `kubeproof-agent`, the Go agent that runs in the owner's cluster |
| `deploy/agent/` | Kubernetes manifests for the agent: read-only, plus two opt-in add-ons |
| `e2e/` | The whole loop against a real kube-apiserver and etcd, compared with what the API server does |
| `action.yml` | The GitHub Action: scan a repository, write SARIF for the Security tab |
| `frontend/` | React and TypeScript website |
| `n8n/` | Discord alerts for urgent findings, deaths and confirmed live credentials, with optional ElevenLabs voice notes |
| `docs/` | The problem and its evidence, threat model, limits, architecture, product notes |

Built with Django REST Framework, Go, React and TypeScript, SSOJet (sign-in), n8n (alerts) and ElevenLabs (spoken alerts).

## Documentation

- [docs/PROBLEM.md](docs/PROBLEM.md): the problem statement and the research behind it
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, the agent protocol, the data model
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): what could go wrong, and what stops it
- [docs/LIMITS.md](docs/LIMITS.md): what KubeProof cannot prove, said plainly
- [docs/PRODUCT.md](docs/PRODUCT.md): who it is for and where it goes
- [DEMO.md](DEMO.md): the three-minute demo, on a laptop or on kind
- [API.md](API.md): every endpoint · [DEPLOY.md](DEPLOY.md): putting it online · [EVALUATION.md](EVALUATION.md): results · [CHANGES.md](CHANGES.md): what changed

## Team

siGnal9
