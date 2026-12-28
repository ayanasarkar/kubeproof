"""Read a token or kubeconfig offline. Nothing here touches the network."""
import base64
import binascii
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit, urlunsplit

import jwt
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

MAX_BYTES = 64 * 1024
# Client certificate groups that mean "this user controls the whole cluster"
ADMIN_GROUPS = ("system:masters", "kubeadm:cluster-admins")
LEGACY_ISSUER = "kubernetes/serviceaccount"
# EKS accepts its tokens for 15 minutes after they were signed
EKS_TOKEN_LIFETIME = timedelta(minutes=15)

ISSUERS = [
    ("GKE", re.compile(r"^https://container\.googleapis\.com/v1/projects/(?P<project>[a-z0-9.:-]+)"
                       r"/(?:locations|zones)/(?P<location>[a-z0-9-]+)/clusters/(?P<name>[a-z0-9-]+)$")),
    ("EKS", re.compile(r"^https://oidc\.eks\.(?P<location>[a-z0-9-]+)\.amazonaws\.com/id/(?P<name>[A-Za-z0-9]+)$")),
    ("AKS", re.compile(r"^https://(?P<location>[a-z0-9]+)\.oic\.prod-aks\.azure\.com/"
                       r"(?P<project>[0-9a-f-]+)/(?P<name>[0-9a-f-]+)/$")),
]

# Names that cloud CLIs write into kubeconfigs. They are claims, not proof.
EKS_ARN = re.compile(r"arn:aws:eks:(?P<location>[a-z0-9-]+):(?P<project>\d{12}):cluster/(?P<name>[A-Za-z0-9_-]+)")
IAM_ARN = re.compile(r"arn:aws:iam::(?P<account>\d{12}):")
GKE_CONTEXT = re.compile(r"^gke_(?P<project>[a-z][a-z0-9-]{4,28}[a-z0-9])_(?P<location>[a-z0-9-]+)_(?P<name>[a-z0-9-]+)$")
EKS_HOST = re.compile(r"\.(?P<location>[a-z]{2}(?:-[a-z]+)+-\d)\.eks\.amazonaws\.com$")
AKS_HOST = re.compile(r"\.(?:hcp|privatelink)\.(?P<location>[a-z0-9]+)\.azmk8s\.io$")

BOOTSTRAP_TOKEN = re.compile(r"[a-z0-9]{6}\.[a-z0-9]{16}")
JWT_SHAPE = re.compile(r"[\w-]+\.[\w-]+\.[\w-]+", re.ASCII)
EKS_TOKEN = re.compile(r"k8s-aws-v1\.[A-Za-z0-9_-]{20,}")

# Local test clusters: names their tools write, and addresses on the same machine
DEV_TOOLS = (("kind-", "kind"), ("minikube", "minikube"), ("docker-desktop", "Docker Desktop"),
             ("k3d-", "k3d"), ("rancher-desktop", "Rancher Desktop"), ("colima", "Colima"),
             ("orbstack", "OrbStack"), ("microk8s", "MicroK8s"))
LOCAL_HOSTS = {"localhost", "host.docker.internal", "kubernetes.docker.internal"}


class ParseError(ValueError):
    """The message is safe to show: it never contains the input."""


@dataclass
class Parsed:
    type: str
    fingerprint: str = ""
    token: str | None = None   # a JWT whose signature can be checked
    issuer: str | None = None
    server: str | None = None
    ca_pem: bytes | None = None
    expires_at: datetime | None = None
    cluster: dict | None = None
    cluster_from_names: bool = False  # cluster details came from names in the file
    identity: dict | None = None  # who the credential says it is
    # What kind of secret is inside: jwt, eks_token, static_token, bootstrap_token,
    # client_cert, client_cert_no_key, oidc_refresh_token, oidc_id_token,
    # access_token, basic_auth or none
    secret: str = "none"
    secret_value: str = ""     # only used to make the fingerprint
    auth_command: str = ""     # the exec plugin a kubeconfig runs to get a token
    key_file: str = ""         # a client key or token kept in another file
    names: list = field(default_factory=list)  # cluster and context names
    hints: list = field(default_factory=list)  # (owner name, evidence) read from names in the file
    local: str = ""            # "", "dev_tool:<tool>", "loopback" or "private"
    # What the credential is bound to (UIDs and names, never secrets), so the owner's
    # own cluster can later tell whether it still works. See claims_from_token().
    claims: dict = field(default_factory=dict)
    client_cert: object = None  # the client certificate, when there is one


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


def sha256(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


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


def _bound(value):
    """{"name", "uid"} from a bound-object claim, or None."""
    if not isinstance(value, dict):
        return None
    name, uid = label(value.get("name"))[:253], label(value.get("uid"))[:64]
    return {"name": name, "uid": uid} if (name or uid) else None


def claims_from_token(claims):
    """Where a service account token is bound. Kubernetes refuses the token once any of
    these objects is deleted or replaced (a new UID), so the owner's cluster can check it."""
    found = {}
    bound = claims.get("kubernetes.io")
    if isinstance(bound, dict):
        for kind in ("serviceaccount", "pod", "secret", "node"):
            if (value := _bound(bound.get(kind))) is not None:
                found[kind] = value
        if isinstance(bound.get("warnafter"), (int, float)):
            found["warn_after"] = int(bound["warnafter"])
    legacy_secret = label(claims.get("kubernetes.io/serviceaccount/secret.name"))[:253]
    legacy_uid = label(claims.get("kubernetes.io/serviceaccount/service-account.uid"))[:64]
    if legacy_secret:
        found["legacy_secret"] = legacy_secret
    if legacy_uid and "serviceaccount" not in found:
        name = label(claims.get("kubernetes.io/serviceaccount/service-account.name"))[:253]
        found["serviceaccount"] = {"name": name, "uid": legacy_uid}
    return found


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
    """Provider, project and location from an issuer URL. Only GKE puts the cluster's
    name in it: for EKS and AKS the last part is a key ID, so the name is left empty."""
    for provider, pattern in ISSUERS:
        match = pattern.fullmatch(issuer or "")
        if match:
            parts = match.groupdict()
            return {"provider": provider, "project": parts.get("project") or "",
                    "location": parts["location"], "name": parts["name"] if provider == "GKE" else ""}
    return None


def _claims(token):
    try:
        return jwt.decode(token, options={"verify_signature": False})
    except Exception:
        raise ParseError("This does not look like a valid token.") from None


def _expiry(claims):
    if not isinstance(claims.get("exp"), (int, float)):
        return None
    try:
        return datetime.fromtimestamp(claims["exp"], tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        raise ParseError("The token has an invalid expiry.") from None


def is_kubernetes_token(claims):
    subject = str(claims.get("sub", ""))
    return ("kubernetes.io" in claims or claims.get("iss") == LEGACY_ISSUER
            or subject.startswith("system:serviceaccount:"))


def _read_token(token, parsed=None):
    claims = _claims(token)
    if not is_kubernetes_token(claims):
        raise ParseError("This token is not a Kubernetes service account token.")
    if parsed is not None:
        parsed.claims.update(claims_from_token(claims))
    return (label(claims.get("iss"))[:500] or None), _expiry(claims), _identity_from_claims(claims)


def _read_eks_token(token, parsed):
    """An EKS token is a signed AWS address. Its date says when it stops working."""
    try:
        url = base64.urlsafe_b64decode(token.split(".", 1)[1] + "==").decode("ascii")
        parts = urlsplit(url)
        query = parse_qs(parts.query)
        signed = datetime.strptime(query["X-Amz-Date"][0], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except (binascii.Error, UnicodeDecodeError, ValueError, KeyError, IndexError):
        raise ParseError("This EKS token could not be read.") from None
    if not (parts.hostname or "").endswith(".amazonaws.com"):
        raise ParseError("This EKS token could not be read.")
    parsed.secret, parsed.secret_value = "eks_token", token
    parsed.expires_at = signed + EKS_TOKEN_LIFETIME
    region = re.fullmatch(r"sts\.([a-z0-9-]+)\.amazonaws\.com", parts.hostname or "")
    if region and not parsed.cluster:
        parsed.cluster = {"provider": "EKS", "project": "", "location": region.group(1), "name": ""}
        parsed.cluster_from_names = True


def _use_token(token, parsed):
    """A token from a kubeconfig: signed, EKS, bootstrap or plain."""
    parsed.secret_value = token
    if EKS_TOKEN.fullmatch(token):
        _read_eks_token(token, parsed)
        return
    if JWT_SHAPE.fullmatch(token):
        claims = _claims(token)
        if is_kubernetes_token(claims):
            parsed.secret, parsed.token = "jwt", token
            parsed.issuer, parsed.expires_at, parsed.identity = _read_token(token, parsed)
        else:  # a login provider's token kept in the token field
            parsed.secret, parsed.expires_at = "oidc_id_token", _expiry(claims)
            parsed.issuer = label(claims.get("iss"))[:500] or None
        return
    if BOOTSTRAP_TOKEN.fullmatch(token):
        parsed.secret = "bootstrap_token"
        parsed.claims["bootstrap_token_id"] = token.split(".", 1)[0]  # the public half
    else:
        parsed.secret = "static_token"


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


def _entries(items):
    return [i for i in (items or []) if isinstance(i, dict)] if isinstance(items, list) else []


def _pick(items, name, key):
    """Return (name, value) for the entry called name, or the first entry."""
    items = _entries(items)
    chosen = next((i for i in items if i.get("name") == name), items[0] if items else {})
    value = chosen.get(key)
    return label(chosen.get("name")), (value if isinstance(value, dict) else {})


def _text(value):
    """Never call str() on YAML: a list or map there is not a valid kubeconfig."""
    if not isinstance(value, str):
        raise ParseError("The kubeconfig could not be read.")
    return value


def _b64(value):
    return base64.b64decode(_text(value).strip(), validate=False)


def _read_user(user, parsed):
    """Find the secret in the chosen user. The order matches the Go scanner."""
    if isinstance(user.get("token"), str) and user["token"].strip():
        _use_token(user["token"].strip(), parsed)
    elif user.get("client-certificate-data"):
        cert = x509.load_pem_x509_certificate(_b64(user["client-certificate-data"]))
        parsed.client_cert = cert
        parsed.claims["cert_serial"] = format(cert.serial_number, "x")[:64]
        parsed.expires_at = cert.not_valid_after_utc
        parsed.identity = _identity_from_cert(cert)
        key = user.get("client-key-data")
        if isinstance(key, str) and key.strip():
            parsed.secret, parsed.secret_value = "client_cert", key.strip()
        else:
            parsed.secret = "client_cert_no_key"
            parsed.secret_value = _text(user["client-certificate-data"]).strip()
            parsed.key_file = label(user.get("client-key"))
    elif isinstance(user.get("auth-provider"), dict):
        config = user["auth-provider"].get("config")
        config = config if isinstance(config, dict) else {}
        for key, kind in (("refresh-token", "oidc_refresh_token"), ("id-token", "oidc_id_token"),
                          ("access-token", "access_token")):
            value = config.get(key)
            if isinstance(value, str) and value.strip():
                parsed.secret, parsed.secret_value = kind, value.strip()
                break
        if parsed.secret == "oidc_id_token" and JWT_SHAPE.fullmatch(parsed.secret_value):
            parsed.expires_at = _expiry(_claims(parsed.secret_value))
        if parsed.secret == "access_token" and isinstance(config.get("expiry"), str):
            try:
                expiry = datetime.fromisoformat(config["expiry"].replace("Z", "+00:00"))
                parsed.expires_at = expiry if expiry.tzinfo else expiry.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        parsed.auth_command = label(user["auth-provider"].get("name"))
    elif isinstance(user.get("password"), str) and user["password"]:
        parsed.secret, parsed.secret_value = "basic_auth", user["password"]
    if isinstance(user.get("exec"), dict):
        command = label(user["exec"].get("command"))
        parsed.auth_command = command.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        args = user["exec"].get("args")
        parsed.names += [label(a) for a in args if isinstance(a, str)][:40] if isinstance(args, list) else []
    if isinstance(user.get("tokenFile"), str):
        parsed.key_file = label(user["tokenFile"])


def _flag(args, name):
    for i, value in enumerate(args[:-1]):
        if value == name:
            return args[i + 1]
    return ""


def _cluster_from_names(parsed):
    """Cloud CLIs write the cluster, region and account into names. Read them, as hints only."""
    found = None
    for name in parsed.names:
        if match := EKS_ARN.search(name):
            found = {"provider": "EKS", **match.groupdict()}
            parsed.hints.append((f"AWS account {match['project']}", "Account ID in the cluster ARN in the file"))
            break
        if match := GKE_CONTEXT.fullmatch(name):
            found = {"provider": "GKE", **match.groupdict()}
            parsed.hints.append((f"GCP project {match['project']}", "Project ID in the gcloud context name in the file"))
            break
    if found is None and parsed.auth_command in ("aws", "aws-iam-authenticator"):
        name = _flag(parsed.names, "--cluster-name") or _flag(parsed.names, "--cluster-id") or _flag(parsed.names, "-i")
        region = _flag(parsed.names, "--region")
        if name or region:
            found = {"provider": "EKS", "project": "", "location": region, "name": name}
    for name in parsed.names:
        if match := IAM_ARN.search(name):
            parsed.hints.append((f"AWS account {match['account']}", "Account ID in an IAM role ARN in the file"))
            break
    host = (urlsplit(parsed.server).hostname or "") if parsed.server else ""
    if found is None and (match := EKS_HOST.search(host)):
        found = {"provider": "EKS", "project": "", "location": match["location"], "name": ""}
    if found is None and (match := AKS_HOST.search(host)):
        found = {"provider": "AKS", "project": "", "location": match["location"], "name": host.split(".", 1)[0]}
    if found:
        parsed.cluster = {key: label(found.get(key, "")) for key in ("provider", "project", "location", "name")}
        parsed.cluster_from_names = True


def _locality(parsed):
    for name in parsed.names:
        for prefix, tool in DEV_TOOLS:
            if name.startswith(prefix):
                return f"dev_tool:{tool}"
    host = (urlsplit(parsed.server).hostname or "").lower() if parsed.server else ""
    if not host:
        return ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "loopback" if host in LOCAL_HOSTS else ""
    if address.is_loopback or address.is_unspecified:
        return "loopback"
    return "private" if address.is_private else ""


def _read_kubeconfig(text, parsed):
    try:
        config = yaml.load(text, Loader=_NoAliasLoader)  # a SafeLoader
        if not isinstance(config, dict) or not isinstance(config.get("clusters"), list):
            raise ParseError("Paste a service account token or a kubeconfig file.")
        context_name, context = _pick(config.get("contexts"), config.get("current-context"), "context")
        cluster_name, cluster = _pick(config.get("clusters"), context.get("cluster"), "cluster")
        user_name, user = _pick(config.get("users"), context.get("user"), "user")
        # Only the names of the context in use: another context may be a different cluster.
        parsed.names = [n for n in (context_name, cluster_name, user_name) if n]
        if cluster.get("server"):
            parsed.server = _clean_url(_text(cluster["server"]))
        if cluster.get("certificate-authority-data"):
            parsed.ca_pem = _b64(cluster["certificate-authority-data"])
            x509.load_pem_x509_certificate(parsed.ca_pem)
        _read_user(user, parsed)
    except ParseError:
        raise
    except Exception:
        raise ParseError("The kubeconfig could not be read.") from None


def _issued_by(cert, ca):
    """True when the CA's key signed this certificate. Proves the file holds a real certificate
    from that CA, which a copied CA certificate alone cannot."""
    try:
        cert.verify_directly_issued_by(ca)
        return True
    except Exception:
        return False


def parse(credential):
    text = credential.strip()
    if not text:
        raise ParseError("Paste a token or a kubeconfig first.")
    if len(text.encode("utf-8", "replace")) > MAX_BYTES:
        raise ParseError("Input is too large (64 KB limit).")
    if EKS_TOKEN.fullmatch(text):
        parsed = Parsed("eks_token")
        _read_eks_token(text, parsed)
    elif JWT_SHAPE.fullmatch(text):
        parsed = Parsed("sa_token", token=text, secret="jwt", secret_value=text)
        parsed.issuer, parsed.expires_at, parsed.identity = _read_token(text, parsed)
    else:
        parsed = Parsed("kubeconfig")
        _read_kubeconfig(text, parsed)
    if parsed.issuer and (cluster := cluster_from_issuer(parsed.issuer)):
        parsed.cluster, parsed.cluster_from_names = cluster, False
    elif parsed.type == "kubeconfig":
        _cluster_from_names(parsed)
    parsed.local = _locality(parsed)
    if parsed.ca_pem:
        ca = x509.load_pem_x509_certificate(parsed.ca_pem)
        parsed.claims["ca_fingerprint"] = hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest()
        if parsed.client_cert is not None:
            parsed.claims["cert_signed_by_ca"] = _issued_by(parsed.client_cert, ca)
    # One record per secret: the same token in two files is one finding.
    parsed.fingerprint = sha256(parsed.secret_value or text)
    return parsed
