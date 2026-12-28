# What changed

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
