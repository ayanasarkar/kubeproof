"""Make everything for the laptop demo: a pretend cluster's signing key, its public keys, and
a "leaked" token bound to a pod. Nothing here is real or works anywhere else.

    python manage.py make_demo --out ../demo          # writes the files, prints the settings to use
    python manage.py make_demo --out ../demo --proof <code>   # the token that registers the demo cluster

Then (see DEMO.md):
    kubeproof-agent demo-cluster -token-file ../demo/leaked-token.txt   # the pretend cluster's API
"""
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.core.management.base import BaseCommand, CommandError

ISSUER = "https://kubernetes.default.svc.cluster.local"  # what kind clusters use
KID = "demo-key-1"


def _key(folder):
    path = folder / "demo-key.pem"
    if path.exists():
        return serialization.load_pem_private_key(path.read_bytes(), password=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    path.chmod(0o600)
    return key


def _token(key, hours, **claims):
    now = datetime.now(timezone.utc)
    body = {"iss": ISSUER, "iat": now, "nbf": now, "exp": now + timedelta(hours=hours), **claims}
    return jwt.encode(body, key, algorithm="RS256", headers={"kid": KID})


class Command(BaseCommand):
    help = "Write the laptop demo: a pretend cluster's keys and a leaked token bound to a pod."

    def add_arguments(self, parser):
        parser.add_argument("--out", default="../demo", help="folder for the demo files (git ignores it)")
        parser.add_argument("--proof", help="print a registration proof for this code (kubeproof:<code>)")

    def handle(self, *args, **options):
        folder = Path(options["out"]).resolve()
        folder.mkdir(parents=True, exist_ok=True)
        key = _key(folder)
        if options["proof"]:
            code = options["proof"].removeprefix("kubeproof:")
            if not code.isalnum():
                raise CommandError("Give the code from the Register page.")
            self.stdout.write(_token(key, 0.15, sub="system:serviceaccount:default:kubeproof-verify",
                                     aud=[f"kubeproof:{code}"]))
            return
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
        (folder / "jwks.json").write_text(json.dumps({"keys": [{**jwk, "kid": KID, "use": "sig", "alg": "RS256"}]}))
        pod, sa = str(uuid.uuid4()), str(uuid.uuid4())
        leaked = _token(key, 24, sub="system:serviceaccount:payments:deployer", aud=[ISSUER],
                        **{"kubernetes.io": {"namespace": "payments",
                                             "pod": {"name": "deployer-6b7f9c-x2k4q", "uid": pod},
                                             "serviceaccount": {"name": "deployer", "uid": sa}}})
        (folder / "leaked-token.txt").write_text(leaked + "\n")
        (folder / "ci").mkdir(exist_ok=True)
        (folder / "ci" / "deploy.env").write_text(f"# committed by mistake\nKUBE_TOKEN={leaked}\n")
        self.stdout.write(f"Wrote the demo to {folder}. Start the backend with these settings:\n")
        self.stdout.write(f"  LOCAL_JWKS_FILE={folder / 'jwks.json'}")
        self.stdout.write(f"  LOCAL_JWKS_ISSUER={ISSUER}")
        self.stdout.write("  DEAD_CONFIRM_SECONDS=30")
