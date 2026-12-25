"""Read a token or kubeconfig offline. Nothing here touches the network."""
import base64
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

import jwt
import yaml
from cryptography import x509
from cryptography.x509.oid import NameOID

MAX_BYTES = 64 * 1024
# Client certificate groups that mean "this user controls the whole cluster"
ADMIN_GROUPS = ("system:masters", "kubeadm:cluster-admins")

ISSUERS = [
    ("GKE", re.compile(r"^https://container\.googleapis\.com/v1/projects/(?P<project>[a-z0-9.:-]+)"
                       r"/(?:locations|zones)/(?P<location>[a-z0-9-]+)/clusters/(?P<name>[a-z0-9-]+)$")),
    ("EKS", re.compile(r"^https://oidc\.eks\.(?P<location>[a-z0-9-]+)\.amazonaws\.com/id/(?P<name>[A-Za-z0-9]+)$")),
    ("AKS", re.compile(r"^https://(?P<location>[a-z0-9]+)\.oic\.prod-aks\.azure\.com/"
                       r"(?P<project>[0-9a-f-]+)/(?P<name>[0-9a-f-]+)/$")),
]


class ParseError(ValueError):
    """The message is safe to show: it never contains the input."""


@dataclass
class Parsed:
    type: str
    fingerprint: str
    token: str | None = None
    issuer: str | None = None
    server: str | None = None
    ca_pem: bytes | None = None
    expires_at: datetime | None = None
    cluster: dict | None = None
    identity: dict | None = None  # who the credential says it is


class _NoAliasLoader(yaml.SafeLoader):
    """Kubeconfigs never need YAML aliases, and a few of them can freeze a server."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ParseError("YAML aliases are not allowed in a kubeconfig.")
        return super().compose_node(parent, index)


def label(value):
    """A short printable string from untrusted input, or '' for anything else."""
    if not isinstance(value, str):
        return ""
    return "".join(c for c in value if c.isprintable())[:253]


def _identity_from_claims(claims):
    """Read the namespace and service account. These are claims, not proof."""
    bound = claims.get("kubernetes.io")
    bound = bound if isinstance(bound, dict) else {}
    account = bound.get("serviceaccount")
    account = account if isinstance(account, dict) else {}
    namespace = label(bound.get("namespace") or claims.get("kubernetes.io/serviceaccount/namespace"))
    name = label(account.get("name") or claims.get("kubernetes.io/serviceaccount/service-account.name"))
    subject = label(claims.get("sub")).split(":")
    if len(subject) == 4 and subject[:2] == ["system", "serviceaccount"]:
        namespace, name = namespace or subject[2], name or subject[3]
    if not (namespace or name):
        return None
    return {"kind": "service_account", "name": name, "namespace": namespace, "groups": []}


def _identity_from_cert(cert):
    """Kubernetes reads the user from CN and the groups from O."""
    def values(oid):
        return [label(a.value) for a in cert.subject.get_attributes_for_oid(oid)]

    names = values(NameOID.COMMON_NAME)
    groups = values(NameOID.ORGANIZATION_NAME)[:10]
    if not (names or groups):
        return None
    return {"kind": "user", "name": names[0] if names else "", "namespace": "", "groups": groups}


def cluster_from_issuer(issuer):
    for provider, pattern in ISSUERS:
        match = pattern.fullmatch(issuer or "")
        if match:
            parts = match.groupdict()
            return {"provider": provider, "project": parts.get("project", ""),
                    "location": parts["location"], "name": parts["name"]}
    return None


def _read_token(token):
    try:
        claims = jwt.decode(token, options={"verify_signature": False})
    except Exception:
        raise ParseError("This does not look like a valid token.") from None
    issuer = claims.get("iss")
    subject = str(claims.get("sub", ""))
    if not ("kubernetes.io" in claims or issuer == "kubernetes/serviceaccount"
            or subject.startswith("system:serviceaccount:")):
        raise ParseError("This token is not a Kubernetes service account token.")
    expires_at = None
    if isinstance(claims.get("exp"), (int, float)):
        try:
            expires_at = datetime.fromtimestamp(claims["exp"], tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            raise ParseError("The token has an invalid expiry.") from None
    return (label(issuer)[:500] or None), expires_at, _identity_from_claims(claims)


def _clean_url(url):
    """Drop user:password, query and fragment before the URL is stored."""
    try:
        parts = urlsplit(url)
        if parts.scheme not in ("https", "http") or not parts.hostname:
            return None
        netloc = parts.netloc.rsplit("@", 1)[-1]
        return urlunsplit((parts.scheme, netloc, parts.path, "", ""))[:500]
    except ValueError:
        return None


def _pick(items, name, key):
    items = [i for i in (items or []) if isinstance(i, dict)]
    chosen = next((i for i in items if i.get("name") == name), items[0] if items else {})
    value = chosen.get(key)
    return value if isinstance(value, dict) else {}


def _text(value):
    """Never call str() on YAML: a list or map there is not a valid kubeconfig."""
    if not isinstance(value, str):
        raise ParseError("The kubeconfig could not be read.")
    return value


def _read_kubeconfig(text, parsed):
    try:
        config = yaml.load(text, Loader=_NoAliasLoader)  # a SafeLoader
        if not isinstance(config, dict) or not isinstance(config.get("clusters"), list):
            raise ParseError("Paste a service account token or a kubeconfig file.")
        context = _pick(config.get("contexts"), config.get("current-context"), "context")
        cluster = _pick(config.get("clusters"), context.get("cluster"), "cluster")
        user = _pick(config.get("users"), context.get("user"), "user")
        if cluster.get("server"):
            parsed.server = _clean_url(_text(cluster["server"]))
        if cluster.get("certificate-authority-data"):
            parsed.ca_pem = base64.b64decode(_text(cluster["certificate-authority-data"]))
            x509.load_pem_x509_certificate(parsed.ca_pem)
        if isinstance(user.get("token"), str):
            parsed.token = user["token"].strip()
            parsed.issuer, parsed.expires_at, parsed.identity = _read_token(parsed.token)
        elif user.get("client-certificate-data"):
            cert = x509.load_pem_x509_certificate(base64.b64decode(_text(user["client-certificate-data"])))
            parsed.expires_at = cert.not_valid_after_utc
            parsed.identity = _identity_from_cert(cert)
    except ParseError:
        raise
    except Exception:
        raise ParseError("The kubeconfig could not be read.") from None


def parse(credential):
    text = credential.strip()
    if not text:
        raise ParseError("Paste a token or a kubeconfig first.")
    if len(text.encode("utf-8", "replace")) > MAX_BYTES:
        raise ParseError("Input is too large (64 KB limit).")
    fingerprint = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    if re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", text, re.ASCII):
        parsed = Parsed("sa_token", fingerprint, token=text)
        parsed.issuer, parsed.expires_at, parsed.identity = _read_token(text)
    else:
        parsed = Parsed("kubeconfig", fingerprint)
        _read_kubeconfig(text, parsed)
    parsed.cluster = cluster_from_issuer(parsed.issuer)
    return parsed
