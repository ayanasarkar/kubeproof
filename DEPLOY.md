# Putting KubeProof online

The `Dockerfile` builds the website and the API into one container, so the site and the API share
one address. That gives you one link to share, and SSOJet sign-in works later without extra setup.

## Render, one step (recommended)

1. Push this repo to GitHub.
2. On Render: New > Blueprint, pick the repo. It reads `render.yaml` and creates the web service
   and a Postgres database. The free plan sleeps when idle, so the first visit takes about a minute.
3. When it is live, open `https://<your-service>.onrender.com/api/health/`. It should say `{"ok": true}`.
4. Open the site and try every sample on the Analyze page.

Until SSOJet is set up, `render.yaml` sets `ALLOW_NO_SIGN_IN=1`, so anyone with the link sees every
finding. Use only the sample credentials on the public demo.

## Turning on SSOJet sign-in

On the Render service, under Environment:

1. Add the `SSOJET_*` variables and `APP_BASE_URL` (steps 2 and 3) FIRST, and only then delete
   `ALLOW_NO_SIGN_IN`. In the other order the server refuses to start.
2. Add `SSOJET_DOMAIN`, `SSOJET_CLIENT_ID` and `SSOJET_CLIENT_SECRET` from the SSOJet dashboard.
   Add `SSOJET_SESSION_KEY` as a long random string.
3. Add `APP_BASE_URL`, set to `https://<your-service>.onrender.com`. In SSOJet, allow
   `https://<your-service>.onrender.com/auth/callback` as the redirect URL.

   In the SSOJet dashboard (from SSOJet's docs, not yet tried by us):
   Applications > Create Application > Regular Web App. Add the redirect URLs under
   Application URIs, and copy the Client ID and Client Secret from Credentials.

### Try sign-in on your laptop

In `backend/.env`:

    SSOJET_DOMAIN=...
    SSOJET_CLIENT_ID=...
    SSOJET_CLIENT_SECRET=...
    SSOJET_SESSION_KEY=...
    APP_BASE_URL=http://localhost:5173

In `frontend/.env`:

    VITE_USE_MOCK=false
    VITE_API_URL=/api
    VITE_AUTH=true

Also allow `http://localhost:5173/auth/callback` as a redirect URL.

## Any other Docker host

```bash
docker build -t kubeproof .
docker run -p 8000:8000 -e PRODUCTION=1 -e SECRET_KEY=<long random string> \
  -e ALLOWED_HOSTS=<your host name> -e ALLOW_NO_SIGN_IN=1 kubeproof
```

The container runs the database migrations itself when it starts. Without `DATABASE_URL` it uses
SQLite inside the container, which is lost when the container is replaced.

## Settings

| Name | Value |
|---|---|
| `PRODUCTION` | `1`. The server then refuses to start without `SECRET_KEY` and sign-in, unless `ALLOW_NO_SIGN_IN=1` |
| `SECRET_KEY` | a long random string: `python -c "import secrets; print(secrets.token_urlsafe(50))"` |
| `ALLOWED_HOSTS` | the site's host name, e.g. `kubeproof.onrender.com` (`.onrender.com` allows any Render name) |
| `DATABASE_URL` | the `postgres://` URL your host gives you |
| `NUM_PROXIES` | `1`, so rate limits count the real visitor, not the host's proxy |
| `SECURE_SSL_REDIRECT` | leave unset on a host with HTTPS. `0` only for a local test over plain http |
| `SSOJET_*`, `APP_BASE_URL` | see "Turning on SSOJet sign-in" |
| `N8N_WEBHOOK_URL`, `N8N_WEBHOOK_SECRET` | see `n8n/README.md` |
| `KUBEPROOF_SIGNING_KEY` | signs death certificates. Base64 of 32 random bytes: `python -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())"`. Without it the key is derived from `SECRET_KEY`, so changing `SECRET_KEY` would change the key and old certificates would no longer verify. Set it, and keep it |
| `DEAD_CONFIRM_SECONDS` | `300` (default). How far apart two public signs of death must be seen before a credential counts as dead |
| `OWNER_DEAD_CONFIRM_SECONDS` | `15` (default). How far apart the owner's agent must see a credential dead twice. Keep it above 10: kube-apiserver accepts a just-deleted pod's token that long |
| `AGENT_POLL_SECONDS`, `AGENT_RECHECK_SECONDS` | `30` and `300` (defaults). How often agents ask for work, and how often one finding is re-checked |
| `CACHE_BACKEND` | leave unset. In production, rate limits and agent replay protection use a database table, created when the container starts (`createcachetable`), so all workers share them |

## Re-checking public signs

`python manage.py recheck` re-checks every open finding once; `--loop --interval 600` keeps going.
Run it on a schedule: Render cron jobs (commented out in `render.yaml`, paid plans), a GitHub Actions
schedule, or any cron that can reach the database. Without it, "Check now" on a finding still works.

## Releases

Push a version tag to publish signed binaries and the agent image:

```bash
git tag v0.2.0 && git push origin v0.2.0
```

`.github/workflows/release.yml` runs every test, then publishes `kubeproof-scan` and `kubeproof-agent` for
Linux, macOS and Windows with checksums, and `ghcr.io/<owner>/kubeproof-agent:<version>` with an SBOM and
build provenance, signed with cosign. The first time, make the package public on GitHub (your profile,
Packages, kubeproof-agent, Package settings), so clusters can pull it.

## The agent

Owners install the agent in their own clusters; see [deploy/agent/README.md](deploy/agent/README.md).
The agent talks to KubeProof over https only (plain http is allowed only to localhost, for development),
so the server must be on https before agents can enroll from a cluster.

## Before judging

1. Keep one GKE test cluster running until judging ends, so the GKE samples verify.
2. Run `scripts/gke-sample.ps1` to add the expired and forged GKE samples, and
   `scripts/gke-check.ps1` to add the real-cluster row to EVALUATION.md. Commit both.
3. Open every sample on the live site and check its answer.

## The scanner in CI

```bash
(cd scanner && go build -o ../kubeproof-scan .)
./kubeproof-scan -json .
```

It exits 1 when it finds a credential, which fails the build. Paths listed in `.kubeproofignore`
are skipped. This repo lists its own invented samples there.
