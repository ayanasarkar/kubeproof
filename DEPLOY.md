# Deploying KubeProof

Two parts: the Django API (any host that runs Python and gives you Postgres) and the
React site (any static host). Check each host's own docs for where to type these values.

## API (backend/)

Build command:

    pip install -r requirements.txt && python manage.py migrate

Start command:

    gunicorn config.wsgi --bind 0.0.0.0:$PORT --workers 2

Environment variables:

| Name | Value |
|---|---|
| `PRODUCTION` | `1` |
| `SECRET_KEY` | a long random string: `python -c "import secrets; print(secrets.token_urlsafe(50))"` |
| `ALLOWED_HOSTS` | the API's host name, e.g. `kubeproof-api.example.com` |
| `CORS_ORIGINS` | the site's address, e.g. `https://kubeproof.example.com` (only needed without sign-in) |
| `DATABASE_URL` | the `postgres://` URL your host gives you |
| `NUM_PROXIES` | `1` (rate limits then count the real visitor, not the host's proxy) |
| `SSOJET_DOMAIN`, `SSOJET_CLIENT_ID`, `SSOJET_CLIENT_SECRET` | from the SSOJet dashboard |
| `SSOJET_SESSION_KEY` | another long random string: it encrypts the sign-in cookie |
| `APP_BASE_URL` | the site's `https://` address. In SSOJet, allow `<APP_BASE_URL>/auth/callback` as the redirect URL |
| `N8N_WEBHOOK_URL`, `N8N_WEBHOOK_SECRET` | from Moyukh's n8n workflow |

With `PRODUCTION=1` the server refuses to start without `SECRET_KEY`, without the
`SSOJET_*` settings (unless you set `ALLOW_NO_SIGN_IN=1`) and without an https
`APP_BASE_URL`. Without sign-in, anyone with the link sees every finding, so use
`ALLOW_NO_SIGN_IN=1` only for a private demo.

**One address for the site and the API.** The sign-in cookie only works when the
browser sees the site and the API at the same address. On your static host, add
rewrite (proxy) rules that send `/api/*` and `/auth/*` to the API server, the same
thing `frontend/vite.config.ts` does on your laptop.

## Site (frontend/)

Build command `npm ci && npm run build`, output folder `dist`. Set:

| Name | Value |
|---|---|
| `VITE_API_URL` | `/api` (through the rewrite rules above) |
| `VITE_AUTH` | `true` |
| `VITE_USE_MOCK` | `false` (or leave it out) |

Single-page app: make the host serve `index.html` for every path (often called a
rewrite or fallback rule), or /findings/3 gives a 404 on reload.

## Before judging

1. Keep one GKE test cluster running until judging ends, so the GKE sample verifies.
2. Add `backend/findings/samples/gke-expired.txt` (steps in samples/README.txt) and run
   `python manage.py make_samples --gke-issuer <the cluster's issuer>` for the forged one.
   Commit the new files.
3. Open every sample on the live site and check its answer.

## The scanner in CI

    (cd scanner && go build -o ../kubeproof-scan .)
    ./kubeproof-scan -json .

It exits 1 when it finds a credential, which fails the build. Paths listed in
`.kubeproofignore` are skipped (this repo lists its own invented samples there).
