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

## Turning on SSOJet sign-in later

On the Render service, under Environment:

1. Delete `ALLOW_NO_SIGN_IN`.
2. Add `SSOJET_DOMAIN`, `SSOJET_CLIENT_ID` and `SSOJET_CLIENT_SECRET` from the SSOJet dashboard.
   Add `SSOJET_SESSION_KEY` as a long random string.
3. Add `APP_BASE_URL`, set to `https://<your-service>.onrender.com`. In SSOJet, allow
   `https://<your-service>.onrender.com/auth/callback` as the redirect URL.
4. The website needs sign-in built in: change the Dockerfile line `ARG VITE_AUTH=false` to `true`,
   push, and Render rebuilds.

## Any other Docker host

```bash
docker build -t kubeproof .                        # add --build-arg VITE_AUTH=true for sign-in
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
| `SSOJET_*`, `APP_BASE_URL` | see "Turning on SSOJet sign-in later" |
| `N8N_WEBHOOK_URL`, `N8N_WEBHOOK_SECRET` | see `n8n/README.md` |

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
