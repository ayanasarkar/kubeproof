"""Write the demo samples. Every credential here is invented or already expired.

    python manage.py make_samples
    python manage.py make_samples --gke-issuer <your test cluster's issuer>   # adds a forged GKE token
    python manage.py make_samples --demo ../scanner/testdata/demo            # files for the scanner demo

The expired GKE sample has to come from a real cluster, because only a real
cluster's public keys can verify it. See samples/README.txt.
"""
import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import jwt
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.core.management.base import BaseCommand

from ...samples import FOLDER

CATALOG = [
    ("gke-expired", "gke-expired.txt", "Expired GKE token",
     "A real token from our test cluster. The signature is verified with Google's public keys, but it is dead."),
    ("gke-forged", "gke-forged.txt", "Forged GKE token",
     "Looks like it is from our test cluster, but the signature does not match its public keys."),
    ("admin-kubeconfig", "admin-kubeconfig.txt", "Admin kubeconfig",
     "A client certificate in system:masters. Kubernetes cannot revoke it, so it is critical."),
    ("legacy-token", "legacy-token.txt", "Legacy token in kube-system",
     "No public keys exist for these, so KubeProof says it cannot check the signature."),
    ("static-token-kubeconfig", "static-token-kubeconfig.txt", "Static token kubeconfig",
     "An unsigned token with no expiry. Nothing to check it against without using it."),
    ("eks-cli-kubeconfig", "eks-cli-kubeconfig.txt", "kubeconfig from the aws CLI",
     "No secret inside, but the file names the AWS account and cluster."),
    ("kind-kubeconfig", "kind-kubeconfig.txt", "kind cluster on 127.0.0.1",
     "An admin key for a test cluster on someone's laptop: low risk."),
    ("old-eks-token", "old-eks-token.txt", "Old EKS token",
     "EKS tokens die 15 minutes after they are made. KubeProof reads the date without using it."),
]
NOTE = """These samples are for the KubeProof demo. Every credential here is invented,
or (gke-expired.txt) a real token that expired long ago. None of them works.

gke-expired.txt is not generated. To add it, from the team's GKE test cluster:
  kubectl create serviceaccount kubeproof-sample
  kubectl create token kubeproof-sample --duration 10m > gke-expired.txt
Wait 10 minutes, then delete the service account. The signature still verifies
with Google's public keys while the cluster exists, and the token is dead.
"""


def _b64(data):
    return base64.b64encode(data).decode()


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _pem_key(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())


def _cert(subject, key, issuer=None, issuer_key=None, ca=False, years=1):
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer or subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=365 * years)))
    if ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return builder.sign(issuer_key or key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def _name(cn, org=None):
    parts = [x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)] if org else []
    return x509.Name(parts + [x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _kubeconfig(name, server, user, ca=None):
    cluster = {"server": server, **({"certificate-authority-data": _b64(ca)} if ca else {})}
    return yaml.safe_dump({
        "apiVersion": "v1", "kind": "Config", "preferences": {}, "current-context": name,
        "clusters": [{"name": name, "cluster": cluster}],
        "contexts": [{"name": name, "context": {"cluster": name, "user": name}}],
        "users": [{"name": name, "user": user}],
    }, sort_keys=False)


def _admin_kubeconfig(name, server, org):
    ca_key, user_key = _key(), _key()
    ca = _cert(_name("kubernetes"), ca_key, ca=True, years=10)
    cert = _cert(_name("kubernetes-admin", org), user_key, _name("kubernetes"), ca_key)
    return _kubeconfig(name, server, {"client-certificate-data": _b64(cert),
                                      "client-key-data": _b64(_pem_key(user_key))}, ca)


def build(gke_issuer=None):
    arn = "arn:aws:eks:ap-south-1:123456789012:cluster/prod-payments"  # AWS's example account ID
    eks_cli = yaml.safe_dump({
        "apiVersion": "v1", "kind": "Config", "current-context": arn,
        "clusters": [{"name": arn, "cluster": {"server": "https://9F3A2C71E4B5D6A8.gr7.ap-south-1.eks.amazonaws.com"}}],
        "contexts": [{"name": arn, "context": {"cluster": arn, "user": arn}}],
        "users": [{"name": arn, "user": {"exec": {
            "apiVersion": "client.authentication.k8s.io/v1beta1", "command": "aws",
            "args": ["--region", "ap-south-1", "eks", "get-token", "--cluster-name", "prod-payments"]}}}],
    }, sort_keys=False)
    legacy = jwt.encode({
        "iss": "kubernetes/serviceaccount",
        "kubernetes.io/serviceaccount/namespace": "kube-system",
        "kubernetes.io/serviceaccount/secret.name": "ci-deployer-token",
        "kubernetes.io/serviceaccount/service-account.name": "ci-deployer",
        "sub": "system:serviceaccount:kube-system:ci-deployer",
    }, _key(), algorithm="RS256", headers={"kid": "kubeproof-sample"})
    url = ("https://sts.ap-south-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
           "&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential="
           + quote("AKIAIOSFODNN7EXAMPLE/20261220/ap-south-1/sts/aws4_request", safe="")  # AWS's example key
           + "&X-Amz-Date=20261220T101500Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host%3Bx-k8s-aws-id"
           "&X-Amz-Signature=" + "0" * 64)
    files = {
        "admin-kubeconfig.txt": _admin_kubeconfig("prod-admin", "https://api.prod.example-shop.test:6443",
                                                  "system:masters"),
        "legacy-token.txt": legacy,
        "static-token-kubeconfig.txt": _kubeconfig("staging", "https://k8s.staging.example-shop.test:6443",
                                                   {"token": "kp-sample-static-token-3f9a2c71e4"}),
        "eks-cli-kubeconfig.txt": eks_cli,
        "kind-kubeconfig.txt": _admin_kubeconfig("kind-kind", "https://127.0.0.1:43215", "kubeadm:cluster-admins"),
        "old-eks-token.txt": "k8s-aws-v1." + base64.urlsafe_b64encode(url.encode()).decode().rstrip("="),
    }
    if gke_issuer:
        files["gke-forged.txt"] = jwt.encode({
            "iss": gke_issuer, "sub": "system:serviceaccount:default:deployer", "aud": [gke_issuer],
            "exp": int((datetime.now(timezone.utc) + timedelta(days=3650)).timestamp()),
            "kubernetes.io": {"namespace": "default", "serviceaccount": {"name": "deployer"}},
        }, _key(), algorithm="RS256", headers={"kid": "kubeproof-forged-sample"})
    return files


def demo_files(files):
    """A folder that looks like a leaky repo, for `kubeproof-scan -send`."""
    def b64(text):
        return _b64(text.encode())

    values = "\n".join("    " + line for line in files["admin-kubeconfig.txt"].splitlines())
    return {
        "README.txt": "Every credential in this folder is invented, for the KubeProof scanner demo.\n",
        "k8s/ci-deployer-secret.yaml": (
            "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/service-account-token\n"
            "metadata:\n  name: ci-deployer-token\n  namespace: kube-system\n"
            f"data:\n  namespace: {b64('kube-system')}\n  token: {b64(files['legacy-token.txt'])}\n"),
        "ci/deploy.yml": (
            "name: deploy\non: [push]\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    env:\n"
            f"      KUBE_CONFIG_DATA: {b64(files['static-token-kubeconfig.txt'])}\n"
            "    steps:\n      - run: kubectl apply -f k8s/\n"),
        "charts/values.yaml": f"replicas: 2\nimage: shop/web:1.4\ncluster:\n  kubeconfig: |\n{values}\n",
        "logs/build-118.log": ("10:15:01 fetching token\n10:15:02 Authorization: Bearer "
                               f"{files['old-eks-token.txt']}\n10:15:03 deployed\n"),
        "kube/eks-config.yaml": files["eks-cli-kubeconfig.txt"],  # no secret: the scanner skips it
    }


class Command(BaseCommand):
    help = "Write the demo samples (all invented or expired)."

    def add_arguments(self, parser):
        parser.add_argument("--gke-issuer", help="your GKE test cluster's issuer, to add a forged GKE token")
        parser.add_argument("--demo", help="also write a leaky-looking demo folder for the scanner here")

    def handle(self, *args, **options):
        files = build(options.get("gke_issuer"))
        FOLDER.mkdir(exist_ok=True)
        for name, text in files.items():
            (FOLDER / name).write_text(text.strip() + "\n")
        catalog = [{"id": i, "file": f, "title": t, "shows": s} for i, f, t, s in CATALOG]
        (FOLDER / "catalog.json").write_text(json.dumps(catalog, indent=2) + "\n")
        (FOLDER / "README.txt").write_text(NOTE)
        self.stdout.write(f"Wrote {len(files)} samples to {FOLDER}")
        if options.get("demo"):
            root = Path(options["demo"])
            for name, text in demo_files(files).items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            self.stdout.write(f"Wrote the scanner demo folder to {root}")
