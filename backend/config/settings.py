import os
from pathlib import Path
from urllib.parse import unquote, urlsplit

from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
if os.getenv("KUBEPROOF_NO_DOTENV") != "1":  # tests that start a fresh server use their own settings
    load_dotenv(BASE_DIR / ".env")


def env_list(name, default=""):
    return [v.strip() for v in os.getenv(name, default).split(",") if v.strip()]


# PRODUCTION=1 on the deployed server: a real SECRET_KEY and sign-in are required, HTTPS is assumed.
PRODUCTION = os.getenv("PRODUCTION") == "1"
DEBUG = os.getenv("DEBUG") == "1" and not PRODUCTION
SECRET_KEY = os.environ.get("SECRET_KEY") or ""
if not SECRET_KEY:
    if PRODUCTION:
        raise ImproperlyConfigured("Set SECRET_KEY: a long random string, kept secret.")
    SECRET_KEY = "dev-only-not-for-production"
ALLOWED_HOSTS = env_list("ALLOWED_HOSTS", "localhost,127.0.0.1")

INSTALLED_APPS = ["rest_framework", "corsheaders", "findings"]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",  # nosniff, HSTS and friends
    "findings.http.security_headers",  # CSP, frame and permissions policies
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",  # the built website, when FRONTEND_DIST is set
    "corsheaders.middleware.CorsMiddleware",
    "findings.http.no_store",
    "findings.http.same_origin_writes",  # a signed-in browser may only change things from the site itself
    "django.middleware.common.CommonMiddleware",
]
X_FRAME_OPTIONS = "DENY"
SECURE_REFERRER_POLICY = "same-origin"
ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"
CORS_ALLOWED_ORIGINS = env_list("CORS_ORIGINS", "http://localhost:5173")

# The built website (frontend/dist). When set, this server also serves the site, so the
# site and the API share one address: one link to share, and the sign-in cookie just works.
FRONTEND_DIST = os.getenv("FRONTEND_DIST", "").strip()
STATIC_URL = "/static/"
WHITENOISE_ROOT = FRONTEND_DIST or None
WHITENOISE_IMMUTABLE_FILE_TEST = r"^.+-[0-9A-Za-z_-]{8,}\.(?:js|css|woff2?)$"  # Vite's hashed file names

# The website's address: where SSOJet sends people back after sign-in, and the links in alerts.
APP_BASE_URL = os.getenv("APP_BASE_URL", "").strip()

# Sign-in with SSOJet: off when nothing is set. A half-filled setup stops the server,
# so it can never run open by mistake.
_sso = {name: os.getenv(name, "").strip() for name in
        ("SSOJET_DOMAIN", "SSOJET_CLIENT_ID", "SSOJET_CLIENT_SECRET", "SSOJET_SESSION_KEY")}
SSOJET = None
if any(_sso.values()):
    if not all(_sso.values()):
        missing = ", ".join(name for name, value in _sso.items() if not value)
        raise ImproperlyConfigured(f"SSOJet sign-in is half set up. Missing in backend/.env: {missing}")
    SSOJET = {
        "DOMAIN": _sso["SSOJET_DOMAIN"],
        "CLIENT_ID": _sso["SSOJET_CLIENT_ID"],
        "CLIENT_SECRET": _sso["SSOJET_CLIENT_SECRET"],
        "SESSION_SECRETS": [_sso["SSOJET_SESSION_KEY"]],
        "APP_BASE_URL": APP_BASE_URL or "http://localhost:5173",
    }
    if os.getenv("SSOJET_ISSUER"):
        SSOJET["ISSUER"] = os.environ["SSOJET_ISSUER"]
    MIDDLEWARE.append("ssojet.django.middleware.SSOJetMiddleware")

if PRODUCTION:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SECURE_HSTS_SECONDS = int(os.getenv("SECURE_HSTS_SECONDS", "31536000"))
    SECURE_SSL_REDIRECT = os.getenv("SECURE_SSL_REDIRECT", "1") == "1"
    SECURE_REDIRECT_EXEMPT = [r"^api/health/$"]  # the host checks health over plain http inside its network
    if not SSOJET and os.getenv("ALLOW_NO_SIGN_IN") != "1":
        raise ImproperlyConfigured("Set the SSOJET_* variables for a public server, "
                                   "or ALLOW_NO_SIGN_IN=1 for a private demo.")
    if SSOJET and not APP_BASE_URL.startswith("https://"):
        raise ImproperlyConfigured("Set APP_BASE_URL to the site's https:// address, for the sign-in redirect.")


def _database():
    if url := os.getenv("DATABASE_URL"):  # what most hosts give you
        parts = urlsplit(url)
        if parts.scheme not in ("postgres", "postgresql"):
            raise ImproperlyConfigured("DATABASE_URL must be a postgres:// URL.")
        return {"ENGINE": "django.db.backends.postgresql", "NAME": parts.path.lstrip("/"),
                "USER": unquote(parts.username or ""), "PASSWORD": unquote(parts.password or ""),
                "HOST": parts.hostname or "", "PORT": str(parts.port or 5432)}
    if os.getenv("DB_NAME"):
        return {"ENGINE": "django.db.backends.postgresql", "NAME": os.environ["DB_NAME"],
                "USER": os.getenv("DB_USER", "postgres"), "PASSWORD": os.getenv("DB_PASSWORD", ""),
                "HOST": os.getenv("DB_HOST", "localhost"), "PORT": os.getenv("DB_PORT", "5432")}
    return {"ENGINE": "django.db.backends.sqlite3", "NAME": BASE_DIR / "db.sqlite3"}


DATABASES = {"default": _database()}

# Rate limits, replay protection for agents and the public-key cache must be shared by every
# server process, so production keeps them in the database (python manage.py createcachetable).
if os.getenv("CACHE_BACKEND", "database" if PRODUCTION else "memory") == "database":
    CACHES = {"default": {"BACKEND": "django.core.cache.backends.db.DatabaseCache",
                          "LOCATION": "kubeproof_cache"}}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
USE_TZ = True
TIME_ZONE = "UTC"
DATA_UPLOAD_MAX_MEMORY_SIZE = 200_000

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [],  # sign-in is SSOJet's session cookie, see findings/auth.py
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.AllowAny"],
    "UNAUTHENTICATED_USER": None,
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_PARSER_CLASSES": ["rest_framework.parsers.JSONParser"],
    "DEFAULT_THROTTLE_CLASSES": ["findings.throttles.Throttle"],
    "DEFAULT_THROTTLE_RATES": {"anon": "300/min", "analyze": "60/min", "registry": "20/min",
                               "recheck": "30/min", "disclose": "10/min", "keys": "20/min",
                               "enroll": "10/min", "agent": "240/min"},
    # Behind a host's proxy, set NUM_PROXIES=1 so rate limits use the real client address
    "NUM_PROXIES": int(os.environ["NUM_PROXIES"]) if os.getenv("NUM_PROXIES") else None,
    "EXCEPTION_HANDLER": "findings.http.errors",
}

# n8n alerts for new high and critical findings
N8N_WEBHOOK_URL = os.getenv("N8N_WEBHOOK_URL", "")
N8N_WEBHOOK_SECRET = os.getenv("N8N_WEBHOOK_SECRET", "")

ALLOWED_TEST_HOSTS = env_list("ALLOWED_TEST_HOSTS")

# Death certificates are signed with this Ed25519 key: base64 of 32 random bytes.
# Empty: a key is derived from SECRET_KEY. Make one with
#   python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"
KUBEPROOF_SIGNING_KEY = os.getenv("KUBEPROOF_SIGNING_KEY", "").strip()
# A public sign of death (a removed key, a deleted issuer, a replaced CA) must be seen on two
# checks at least this many seconds apart before KubeProof calls a credential dead.
DEAD_CONFIRM_SECONDS = int(os.getenv("DEAD_CONFIRM_SECONDS", "300"))
# kube-apiserver caches a successful token login for 10 seconds, so a credential whose pod or
# service account was just deleted can still work that long. The owner's agent must see it dead
# twice, this far apart, before KubeProof calls it dead. (Measured: e2e/real_cluster.py.)
OWNER_DEAD_CONFIRM_SECONDS = int(os.getenv("OWNER_DEAD_CONFIRM_SECONDS", "15"))
# How often an agent re-checks a finding it has already checked, unless someone asks sooner.
AGENT_RECHECK_SECONDS = int(os.getenv("AGENT_RECHECK_SECONDS", "300"))
AGENT_POLL_SECONDS = int(os.getenv("AGENT_POLL_SECONDS", "30"))
LOCAL_JWKS_FILE = os.getenv("LOCAL_JWKS_FILE", "")
LOCAL_JWKS_ISSUER = os.getenv("LOCAL_JWKS_ISSUER", "")
