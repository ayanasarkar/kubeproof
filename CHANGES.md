# What changed

## 31 December: alerts you can hear

**Voice notes with ElevenLabs.** The n8n workflow can attach a spoken voice note to each Discord alert,
made with ElevenLabs text to speech. The spoken line names only the event, the risk and the finding
number, never the cluster, owner or repository. Without a key, or if ElevenLabs fails, the alert goes out
as text alone. The workflow now answers KubeProof before it posts, so a slow alert never times out the
backend. Tested on n8n 2.50.23 against stand-in services: see `n8n/README.md`.

## 29 December: from a working product to one you can hand a customer

**Tested against a real Kubernetes API server.** `e2e/real_cluster.py` runs the whole loop against
the real kube-apiserver and etcd (1.30, 1.32 and 1.33, in CI): real service accounts, pods, RBAC,
tokens and deletions, with the agent limited to the rights in `deploy/agent/`. Every verdict is compared
with what the API server itself does with the leaked token: 24 of 24 agree, 0 live credentials called dead.

**A real bug it found, fixed.** kube-apiserver keeps accepting a token for about 10 seconds after its
pod or service account is deleted, because it caches successful logins. KubeProof used to call that
credential dead at once. Now the owner's agent must see it dead twice, at least 15 seconds apart
(`OWNER_DEAD_CONFIRM_SECONDS`), and the confirming check is asked for as soon as the window passes. The
certificate carries both signed observations. Kill plans no longer say a token stops working "at once".
It also showed two misleading messages, both fixed: a delete forbidden by RBAC was reported as "something
still depends on it", and as "not allowed to read".

**Ask me before each kill.** A third kill policy: the agent kills only a credential a person approved
on its finding page, within the hour, and only when nothing depends on it. Each approval goes in the ledger.

**Into any repository's CI.** `action.yml` is a GitHub Action, and `kubeproof-scan -sarif FILE` writes
SARIF 2.1.0, so findings show in GitHub's Security tab, with paths relative to the repository and never
a secret (CI checks this).

**Shipping.** `release.yml` publishes, on a version tag, signed binaries for Linux, macOS and Windows,
and the agent image on ghcr.io with an SBOM and provenance, signed with cosign. CodeQL scans all four
languages; Dependabot keeps dependencies current. Version 0.2.0 everywhere.

**Checks:** 110 backend tests on both SQLite and PostgreSQL 16 (CI now runs both), migration 0004
checked on PostgreSQL with old data, the agent's tests and 22 decisions, the scanner's tests, the
real-API test on three Kubernetes versions, the Action run on the repository's own fixtures, and the
laptop demo run end to end.

## 28 December, later: from a lookup tool to a kill switch

The problem changed. Before, KubeProof answered "whose cluster is this?". Now it answers the
question the research says matters: **is this leaked credential dead yet, and can we prove it?**
See [docs/PROBLEM.md](docs/PROBLEM.md).

**New: the agent** (`agent/`, Go, standard library only)

- Runs in the owner's cluster, polls KubeProof over https, signs every request (Ed25519, timestamp,
  single-use nonce) and every observation (DSSE).
- Checks bound pods, Secrets and nodes by UID, service accounts, legacy tokens and bootstrap tokens
  by salted hash (the token never leaves the cluster), and client certificates against the CA.
- Asks the cluster what the identity may do (8 SubjectAccessReview probes) and calls it "defanged"
  when no role is bound to it.
- Kills only with three locks open, only the exact object (UID precondition), only when nothing
  depends on it, at most 10 an hour. Re-checks after the kill.
- `verify` checks a death certificate offline; `selftest` runs 22 decisions; `demo-cluster` simulates
  a cluster for the laptop demo.
- Kubernetes manifests in `deploy/agent/`: read-only by default, two opt-in add-ons, non-root,
  read-only filesystem. Image: `agent/Dockerfile` (distroless).

**Backend**

- Liveness for every finding: live, live and unrevocable, possibly live, defanged, dead, unknown,
  invalid, no secret. A public sign of death (key removed from the JWKS, cluster gone, CA replaced)
  must be seen twice. Errors never count as death.
- Death certificates (DSSE, Ed25519), public and verifiable in the browser or with the agent;
  withdrawn if the owner's cluster later sees the credential alive.
- A hash-chained ledger per workspace, and `/ledger/verify/`.
- Workspaces: each person gets their own; scanner API keys (`kp_...`) that can send but not read;
  disclosures that send a finding to another workspace's registered cluster.
- Kill plans per credential type, saying how each step is confirmed.
- `python manage.py recheck` re-checks public signs; `make_demo` writes the laptop demo.
- Hardening: an owner's contact only with proof the leak is theirs; keyed fingerprints for guessable
  secrets; CSP, no framing, HSTS; an Origin check on cookie-authenticated writes; rate limits shared
  across workers; tests that fail if anything tries the network.
- New alerts: `finding.dead` (with how long it lived), `finding.live`, `finding.live_unrevocable`.
- Migration `0004` moves existing findings and clusters into one "Team" workspace.

**Website**

- Findings: still alive, proven dead and median time to dead; an "Alive?" column and filter.
- The finding page: "Is it still alive?", "How to kill it", what it may do, a timeline with ledger
  hashes, and sending it to the owner.
- Clusters: agents, "Connect an agent" with the install commands, and the kill policy.
- Settings: workspace and scanner keys. A public death certificate page.
- Landing page: the new problem, the evidence with sources, and the find-to-proof loop.

**Checks:** 106 backend tests, agent tests with the race detector, 22 of 22 agent decisions, the
scanner tests, the evaluation (21/21, 8/8, 22/22, 0 false "dead", 0 connections), the frontend build,
and the full loop of [DEMO.md](DEMO.md) run end to end. CI now runs the agent too.

**Docs:** README, API.md, DEMO.md, SECURITY.md, and `docs/` (problem and evidence, architecture,
threat model, limits, product).

## 28 December: finishing everything except SSOJet

- **Results table:** `python manage.py evaluate` runs one credential of every kind (21 in total)
  through KubeProof with all network connections blocked and counted, and writes
  [EVALUATION.md](EVALUATION.md). It also runs as a test, so CI fails if a verdict ever changes.
  Result: 21 of 21 as expected, 0 connections, and the scanner found 4 of 4 hidden leaks.
- **Real-cluster scripts:** `scripts/gke-check.ps1` checks a real GKE token and adds the row to
  EVALUATION.md. `scripts/gke-sample.ps1` makes the expired and forged GKE samples, 10-minute wait included.
- **One-container deploy:** the `Dockerfile` builds the site and the API into one container, and
  Django serves the site, so there is one address. `render.yaml` deploys it on Render in one step,
  and `/api/health/` answers the host's health check. A new CI job builds the container and checks
  it, because Docker Hub could not be reached from where this was made.
- **n8n workflow:** `n8n/kubeproof-alerts.json` checks the shared secret and posts high and
  critical findings to Discord. Tested end to end with n8n 2.50: scanner, then API, then n8n,
  then Discord, and a wrong secret gets 401. Setup is in `n8n/README.md`.
- **README, SUBMISSION.md** (the text for Craftora) and screenshots in `docs/images/`.
- **Demo video** (sent separately): 71 seconds with captions, filmed from the running app.
- **Analyze page:** an optional field for the API server's certificate, so a kubeconfig's CA can
  be matched. The "could not check" note now points to it.
- **EKS and AKS:** the cluster name is left empty instead of showing the provider's key ID.

## 27 December: the P0 fixes and the merge

This version joins three pieces of work:

- **Ayana's SSOJet sign-in** (from kubeproof signin.zip): the SSOJet SDK, the session cookie,
  `/auth/session`, and the sign-in gate and sign-out on the site.
- **Ayana's navbar** (from kubeproof navbar.zip): the compact navbar, the scroll effects and the
  landing page changes.
- **The P0 fixes and new features** below.

Tested: 68 backend tests (also with a filled-in `backend/.env` present), 15 Go tests (also with
the race detector, plus 45 seconds of fuzzing), the frontend build, and a real scanner run against
the API under gunicorn, through the Vite proxy that sign-in uses.

## Bugs fixed

1. **Kubeconfigs with a plain token were refused with 400.** kind, bootstrap and Rancher-style
   tokens now give a finding: static tokens are high risk, bootstrap tokens medium.
2. **aws-CLI and gcloud kubeconfigs were called "medium, treat it as real".** They hold no secret,
   so they are now low, and KubeProof reads the AWS account, region and cluster from the ARN, or the
   GCP project from the gcloud context name. These are marked as hints, not proof.
3. **The scanner missed base64.** It now decodes base64 once, so it finds tokens in Kubernetes
   Secrets (`data.token`) and kubeconfigs in CI variables (`KUBE_CONFIG_DATA`). It also cuts out
   kubeconfigs that are indented inside other YAML (ConfigMaps, Helm values).
4. **The site showed invented data unless told otherwise.** Sample data is now used only when
   `VITE_USE_MOCK=true`, and a banner says so.
5. **The report never said where a key was found.** `/analyze/` takes a `source`, the scanner sends
   `file:line` (with `-source-prefix` for a repo URL), and the report lists every place.
6. **The same key in two files became two findings.** The fingerprint is now the SHA-256 of the
   secret itself, in the backend and the scanner alike, so they always agree.
7. **A certificate without its private key was rated by its group.** It can't log in, so it is now
   low risk, and the report says where the key file was.
8. **The server could not boot under gunicorn** (circular import). The rate limits now live in
   `throttles.py`, and a test boots the app the way a server does.
9. **An EKS token row had a blank title** in the findings list. It now says, for example,
   "EKS cluster in ap-south-1".

## New

- **Limits on every finding:** what could not be checked and why (legacy token, self-managed issuer,
  server not on the allow list, unsigned secret). Shown on the page and in the report.
- **Proof receipt:** for a checked signature, the report gives the issuer, key list, key ID and time,
  so the owner can repeat the check without trusting us.
- **Owner registry with proof of control.** Owners register a cluster with a token made for a one-time
  KubeProof audience (GKE, EKS, AKS) or a certificate signed by the cluster's CA (self-managed).
  Neither proof is a working key. Leaks from their cluster then name them with high confidence and
  show their contact. With sign-in on, the registry needs sign-in and each code belongs to the
  SSOJet user who asked for it.
- **More secrets understood:** EKS tokens (expiry read from the signed date), OIDC refresh and ID
  tokens, gcloud access tokens with expiry, passwords.
- **Local clusters:** kind, minikube, Docker Desktop, k3d and others are low risk. A plain 127.0.0.1
  (k3s) is not called harmless, and private addresses are noted.
- **Samples:** `GET /api/samples/` (open) and a "Try a sample" panel. Six invented or expired
  credentials, each with a different verdict. `python manage.py make_samples` rebuilds them.
- **n8n alert** when a finding first becomes high or critical, without the credential.
- **Scanner:** `.kubeproofignore`, EKS tokens, refuses an `-api` URL with a password in it.
- **Deploy:** gunicorn, `DATABASE_URL`, `PRODUCTION=1` checks (secret key, SSOJet, https
  `APP_BASE_URL`), `NUM_PROXIES`, `DEPLOY.md`.
- **CI:** `.github/workflows/ci.yml` runs all tests, builds the site and scans the repo with KubeProof itself.
- **Demo folder:** `scanner/testdata/demo` looks like a leaky repo. Run
  `kubeproof-scan -send scanner/testdata/demo` with the backend running, for the video.
- **Tests ignore your `.env`:** every test sets sign-in on or off itself, so real SSOJet values in
  `backend/.env` never change the results.

## How sign-in and the rest fit together

- Analyzing stays open, so the scanner on your computer can send findings without signing in.
- Reading findings needs sign-in, and everyone signed in sees the same team list.
- The registry needs sign-in. Your registrations are yours to list and remove, but every leak from
  a registered cluster names its owner, whoever finds it.

## Left to do

These need your own accounts, so they could not be done here:

- Run `scripts/gke-check.ps1` and `scripts/gke-sample.ps1` with your GKE test cluster, and commit
  the results.
- Deploy on Render (DEPLOY.md), then put the live link in SUBMISSION.md.
- Upload the demo video and put its link in SUBMISSION.md.
- SSOJet sign-in, last (DEPLOY.md, "Turning on SSOJet sign-in later").
- Close the old branch `raj7deep/first-task`: merging it would delete about 2,900 lines.

## New environment variables

Backend: `APP_BASE_URL`, `SSOJET_DOMAIN`, `SSOJET_CLIENT_ID`, `SSOJET_CLIENT_SECRET`,
`SSOJET_SESSION_KEY`, `PRODUCTION`, `NUM_PROXIES`, `DATABASE_URL`, `ALLOW_NO_SIGN_IN`,
`N8N_WEBHOOK_URL`, `N8N_WEBHOOK_SECRET`.
Frontend: `VITE_AUTH`, and `VITE_USE_MOCK` now defaults to the backend. See the `.env.example` files.

Run `python manage.py migrate` after pulling: migration 0003 adds the new fields and tables.
