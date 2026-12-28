"""Run KubeProof on one credential of every kind it understands and write EVALUATION.md.

    python manage.py evaluate
    python manage.py evaluate --scanner ../scanner/kubeproof-scan    # adds the scanner table
    python manage.py evaluate --agent ../agent/kubeproof-agent       # adds the agent's decisions

All network connections are blocked while it runs, and each one tried is counted.
The cloud providers' public key pages are simulated with keys made here, so the
signature checks run the real code path without contacting Google, AWS or Azure.
Nothing is saved: every analysis is rolled back.
"""
import json
import socket
import statistics
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import jwt
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import settings
from django.core.cache import cache
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.test import override_settings

from ... import liveness
from ...analyze import analyze
from ...models import RegisteredCluster, Workspace
from ...verify import HttpStatus
from ...testutil import b64, eks_token, key_pem, kubeconfig, make_cert

GKE = "https://container.googleapis.com/v1/projects/eval-shop-prod/locations/asia-south1/clusters/payments"
EKS = "https://oidc.eks.ap-south-1.amazonaws.com/id/EVAL0123456789ABCDEF"
AKS = ("https://centralindia.oic.prod-aks.azure.com/00000000-1111-2222-3333-444444444444/"
       "55555555-6666-7777-8888-999999999999/")
SHOP = "https://k8s.acme-payments.test:6443"  # an invented company on a reserved test domain
KEYS = {issuer: rsa.generate_private_key(public_exponent=65537, key_size=2048) for issuer in (GKE, EKS, AKS)}
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
CLIENT = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwks_uri(issuer):
    return issuer.rstrip("/") + ("/openid/v1/jwks" if "azure" in issuer else "/jwks")


def fake_provider(url):
    """Stands in for the providers' public discovery and key pages."""
    for issuer, key in KEYS.items():
        if url == issuer.rstrip("/") + "/.well-known/openid-configuration":
            return {"issuer": issuer, "jwks_uri": _jwks_uri(issuer)}
        if url == _jwks_uri(issuer):
            jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
            return {"keys": [{**jwk, "kid": "k1"}]}
    raise ValueError("not a provider page")


def token(issuer, key=None, hours=1, kid="k1", sub="system:serviceaccount:prod:deployer"):
    claims = {"iss": issuer, "sub": sub}
    if hours is not None:
        claims["exp"] = datetime.now(timezone.utc) + timedelta(hours=hours)
    return jwt.encode(claims, key or KEYS.get(issuer, OTHER), algorithm="RS256", headers={"kid": kid})


def admin_user(group="system:masters"):
    return {"client-certificate-data": b64(make_cert("kubernetes-admin", CLIENT, group=group)),
            "client-key-data": b64(key_pem(CLIENT))}


def eks_cli_kubeconfig():
    arn = "arn:aws:eks:ap-south-1:123456789012:cluster/payments"
    return yaml.safe_dump({
        "apiVersion": "v1", "kind": "Config", "current-context": arn,
        "clusters": [{"name": arn, "cluster": {"server": "https://ABC.gr7.ap-south-1.eks.amazonaws.com"}}],
        "contexts": [{"name": arn, "context": {"cluster": arn, "user": arn}}],
        "users": [{"name": arn, "user": {"exec": {"command": "aws", "args": ["eks", "get-token"]}}}],
    })


# (what it is, credential, expected risk, expected signature, expected status, expected liveness)
CASES = [
    ("GKE token", lambda: token(GKE), "high", "verified", "possibly_live", "possibly_live"),
    ("GKE token, signed by someone else", lambda: token(GKE, OTHER), "low", "failed", "unknown", "invalid"),
    ("GKE token, expired", lambda: token(GKE, hours=-1), "low", "verified", "expired", "dead"),
    ("GKE token, signing key rotated away", lambda: token(GKE, kid="old"), "medium", "not_checked", "unknown", "unknown"),
    ("EKS token (service account)", lambda: token(EKS), "high", "verified", "possibly_live", "possibly_live"),
    ("AKS token", lambda: token(AKS), "high", "verified", "possibly_live", "possibly_live"),
    ("GKE token, cluster owner registered", lambda: token(GKE, sub="system:serviceaccount:ci:runner"),
     "high", "verified", "possibly_live", "possibly_live"),
    ("Legacy token in kube-system, no expiry",
     lambda: token("kubernetes/serviceaccount", OTHER, hours=None, sub="system:serviceaccount:kube-system:ci"),
     "high", "not_checked", "unknown", "unknown"),
    ("Self-managed cluster token", lambda: token("https://k8s.internal.example.com", OTHER),
     "medium", "not_checked", "unknown", "unknown"),
    ("Token pointing at a cloud metadata address", lambda: token("http://169.254.169.254/latest", OTHER),
     "medium", "not_checked", "unknown", "unknown"),
    ("Admin kubeconfig (system:masters)", lambda: kubeconfig(SHOP, admin_user()),
     "critical", "not_checked", "unknown", "unknown"),
    ("Client certificate without its key",
     lambda: kubeconfig(SHOP, {"client-certificate-data": admin_user()["client-certificate-data"]}),
     "low", "not_checked", "unknown", "no_secret"),
    ("kind cluster admin on 127.0.0.1",
     lambda: kubeconfig("https://127.0.0.1:43215", admin_user("kubeadm:cluster-admins"), name="kind-kind"),
     "low", "not_checked", "unknown", "unknown"),
    ("k3s admin on 127.0.0.1", lambda: kubeconfig("https://127.0.0.1:6443", admin_user(), name="default"),
     "critical", "not_checked", "unknown", "unknown"),
    ("Static token kubeconfig", lambda: kubeconfig(SHOP, {"token": "s3cr3t-static-token-value"}),
     "high", "not_checked", "unknown", "unknown"),
    ("Bootstrap token kubeconfig", lambda: kubeconfig(SHOP, {"token": "abcdef.0123456789abcdef"}),
     "medium", "not_checked", "unknown", "unknown"),
    ("OIDC refresh token kubeconfig",
     lambda: kubeconfig(SHOP, {"auth-provider": {"name": "oidc", "config": {"refresh-token": "r3fr3sh"}}}),
     "high", "not_checked", "unknown", "unknown"),
    ("kubeconfig from the aws CLI (no secret)", eks_cli_kubeconfig, "low", "not_checked", "unknown", "no_secret"),
    ("kubeconfig from gcloud (no secret)",
     lambda: kubeconfig("https://34.100.1.2", {"exec": {"command": "gke-gcloud-auth-plugin"}},
                        name="gke_shop-prod-4411_asia-south1_web"),
     "low", "not_checked", "unknown", "no_secret"),
    ("EKS token, 2 minutes old", lambda: eks_token(minutes_ago=2), "high", "not_checked", "unknown", "unknown"),
    ("EKS token, an hour old", lambda: eks_token(minutes_ago=60), "low", "not_checked", "expired", "dead"),
]

# Public signs of death. Each runs the real re-check logic on a verified GKE token, with what
# the provider answers on each check simulated. (name, answers on each check, confirm seconds, expected)
LIFECYCLE = [
    ("The signing key is removed from the issuer", [set(), set()], 0, "dead"),
    ("The cluster is deleted (its issuer page answers 404)", [HttpStatus(404), HttpStatus(404)], 0, "dead"),
    ("The issuer answers HTTP 500", [HttpStatus(500), HttpStatus(500)], 0, "possibly_live"),
    ("The issuer times out", [TimeoutError(), TimeoutError()], 0, "possibly_live"),
    ("The issuer answers with something that is not a key list", [ValueError(), ValueError()], 0, "possibly_live"),
    ("The key is missing once, then back, then missing again", [set(), {"k1"}, set()], 0, "possibly_live"),
    ("Nothing changes", [{"k1"}, {"k1"}], 0, "possibly_live"),
    ("The key is gone, but the second check comes too soon", [set(), set()], 600, "possibly_live"),
]

SCANNER_EXPECTED = {
    "k8s/ci-deployer-secret.yaml": ("sa_token", "base64"),
    "ci/deploy.yml": ("kubeconfig", "base64"),
    "charts/values.yaml": ("kubeconfig", ""),
    "logs/build-118.log": ("eks_token", ""),
}
HIDDEN_HOW = {
    "k8s/ci-deployer-secret.yaml": "Kubernetes Secret, token in base64",
    "ci/deploy.yml": "CI variable KUBE_CONFIG_DATA, kubeconfig in base64",
    "charts/values.yaml": "kubeconfig indented inside Helm values",
    "logs/build-118.log": "EKS token in a build log",
}


def owner_text(finding):
    if not finding.owners:
        return "none"
    first = finding.owners[0]
    return f"{first['name']} ({first['confidence']})"


def cluster_text(finding):
    c = finding.cluster
    if not c:
        return "-"
    return " ".join(v for v in (c["provider"], c["name"] or "", f"({c['location']})" if c["location"] else "") if v)


class Command(BaseCommand):
    help = "Analyze one credential of every kind, with the network blocked, and write EVALUATION.md."

    def add_arguments(self, parser):
        parser.add_argument("--output", default=str(Path(settings.BASE_DIR).parent / "EVALUATION.md"))
        parser.add_argument("--scanner", help="path to a built kubeproof-scan, to add the scanner table")
        parser.add_argument("--agent", help="path to a built kubeproof-agent, to add its decisions")

    def handle(self, *args, **options):
        cache.clear()
        attempts = []

        def blocked(sock, address, *rest):
            attempts.append(address)
            raise OSError("network blocked during evaluation")

        rows, times, passed = [], [], 0
        with patch("findings.verify._fetch_json", side_effect=fake_provider), \
                patch.object(socket.socket, "connect", blocked), \
                patch.object(socket.socket, "connect_ex", blocked), \
                patch.object(settings, "LOCAL_JWKS_FILE", ""), patch.object(settings, "ALLOWED_TEST_HOSTS", []):
            for name, make, risk, signature, status, alive in CASES:
                with transaction.atomic():
                    workspace = Workspace.objects.create(name="evaluation")
                    if "owner registered" in name:
                        RegisteredCluster.objects.create(workspace=workspace, owner_name="Eval Shop",
                                                         contact="security@shop.example", method="token", issuer=GKE)
                    start = time.perf_counter()
                    finding = analyze(make(), source="evaluation", workspace=workspace)
                    times.append((time.perf_counter() - start) * 1000)
                    got = (finding.risk, finding.signature, finding.status, finding.liveness)
                    ok = got == (risk, signature, status, alive)
                    passed += ok
                    rows.append((name, finding, ok, (risk, signature, status, alive)))
                    transaction.set_rollback(True)
            lifecycle_rows = self.run_lifecycle()

        scanner_rows = self.run_scanner(options.get("scanner"))
        agent = self.run_agent(options.get("agent"))
        text = self.render(rows, times, passed, attempts, scanner_rows, lifecycle_rows, agent)
        Path(options["output"]).write_text(text, encoding="utf-8")
        failed = [r for r in rows if not r[2]] + [r for r in scanner_rows if not r[-1]] + \
            [r for r in lifecycle_rows if not r[-1]] + ([1] if agent and agent["passed"] != agent["total"] else [])
        self.stdout.write(f"{passed}/{len(rows)} verdicts as expected, {len(attempts)} network connections tried. "
                          f"Wrote {options['output']}")
        if failed or attempts:
            for name, finding, _, expected in [r for r in rows if not r[2]]:
                self.stdout.write(f"  MISMATCH {name}: got {(finding.risk, finding.signature, finding.status, finding.liveness)}, "
                                  f"expected {expected}")
            for name, got, expected, _ in [r for r in lifecycle_rows if not r[-1]]:
                self.stdout.write(f"  MISMATCH {name}: got {got}, expected {expected}")
            raise CommandError("The evaluation did not match what was expected.")

    def run_lifecycle(self):
        rows = []
        for name, answers, confirm, expected in LIFECYCLE:
            with transaction.atomic(), override_settings(DEAD_CONFIRM_SECONDS=confirm):
                finding = analyze(token(GKE), source="evaluation", workspace=Workspace.objects.create(name="evaluation"))
                with patch("findings.liveness.verify.current_kids", side_effect=answers):
                    for _ in answers:
                        change = liveness.recheck_public(finding)
                        if change:
                            from ...lifecycle import transition
                            transition(finding, *change[:3], kind="rechecked", evidence=change[3])
                got = finding.liveness
                rows.append((name, got, expected, got == expected))
                transaction.set_rollback(True)
        return rows

    def run_agent(self, agent):
        if not agent:
            return None
        result = subprocess.run([agent, "selftest", "-json"], capture_output=True, text=True, timeout=120)
        if result.returncode not in (0, 1):
            raise CommandError(f"The agent selftest failed: {result.stderr.strip()}")
        return json.loads(result.stdout)

    def run_scanner(self, scanner):
        if not scanner:
            return []
        demo = Path(settings.BASE_DIR).parent / "scanner" / "testdata" / "demo"
        result = subprocess.run([scanner, "-json", str(demo)], capture_output=True, text=True, timeout=60)
        if result.returncode not in (0, 1):
            raise CommandError(f"The scanner failed: {result.stderr.strip()}")
        found = {f["file"]: f for f in json.loads(result.stdout or "[]")}
        rows = []
        for path, (kind, encoding) in SCANNER_EXPECTED.items():
            f = found.pop(path, None)
            ok = bool(f) and f["type"] == kind and f.get("encoding", "") == encoding
            rows.append((path, HIDDEN_HOW[path], f, ok))
        for path, f in found.items():  # anything else found is a false alarm
            rows.append((path, "not expected", f, False))
        rows.append(("kube/eks-config.yaml", "aws-CLI kubeconfig with no secret: must be skipped",
                     None, "kube/eks-config.yaml" not in found))
        return rows

    def render(self, rows, times, passed, attempts, scanner_rows, lifecycle_rows=(), agent=None):
        lines = [
            "# KubeProof evaluation",
            "",
            f"Generated by `python manage.py evaluate` on {datetime.now(timezone.utc):%d %b %Y %H:%M} UTC.",
            "",
            f"- **{passed} of {len(rows)}** credentials got exactly the expected verdict.",
            f"- **{len(attempts)} network connections** were made: every connection was blocked and counted.",
            "- **0 logins.** KubeProof never sends a credential anywhere.",
            f"- Median time per analysis: **{statistics.median(times):.1f} ms**.",
            "",
            "The credentials were made for this test, and the cloud providers' public key pages were",
            "simulated with keys made here. The signature checks run KubeProof's real code, including",
            "its address allow list. See \"Real cluster checks\" for runs against real providers.",
            "",
            "| Credential | Signature | Status | Alive? | Risk | Cluster | Likely owner | As expected |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for name, f, ok, _ in rows:
            lines.append(f"| {name} | {f.signature} | {f.status} | {f.liveness} | {f.risk} | {cluster_text(f)} | "
                         f"{owner_text(f)} | {'yes' if ok else 'NO'} |")
        if lifecycle_rows:
            false_dead = sum(1 for _, got, expected, _ in lifecycle_rows if got == "dead" and expected != "dead")
            ok_count = sum(1 for r in lifecycle_rows if r[-1])
            lines += [
                "",
                "## Public signs of death",
                "",
                f"**{ok_count} of {len(lifecycle_rows)}** re-check scenarios as expected. "
                f"**Live credentials called dead: {false_dead}.** A sign of death must be seen on two checks,",
                "`DEAD_CONFIRM_SECONDS` apart (300 by default), and a provider error is never a sign of death.",
                "Each runs KubeProof's real re-check code on a verified GKE token; what the provider answers is simulated.",
                "",
                "| What happens at the issuer | Verdict | Expected | As expected |",
                "|---|---|---|---|",
            ]
            for name, got, expected, ok in lifecycle_rows:
                lines.append(f"| {name} | {got} | {expected} | {'yes' if ok else 'NO'} |")
        if agent:
            lines += [
                "",
                "## The agent's decisions inside the cluster",
                "",
                f"`kubeproof-agent selftest` runs every decision against a simulated Kubernetes API: "
                f"**{agent['passed']} of {agent['total']}** as expected, "
                f"**live credentials called dead: {agent['false_dead']}**. Errors and missing permissions give",
                "\"unknown\", never \"dead\". Kills happen only when the owner allows them and nothing depends on the object.",
                "",
                "| Situation in the cluster | Verdict / action | As expected |",
                "|---|---|---|",
            ]
            for row in agent["rows"]:
                lines.append(f"| {row['name']} | {row['got']} | {'yes' if row['ok'] else 'NO'} |")
        if scanner_rows:
            found = sum(1 for r in scanner_rows if r[2] and r[3])
            lines += [
                "",
                "## Scanner: leaks hidden the way they really are",
                "",
                f"`kubeproof-scan -json scanner/testdata/demo` found {found} of {len(SCANNER_EXPECTED)} hidden "
                "credentials and correctly skipped the kubeconfig that holds no secret.",
                "",
                "| File | How it is hidden | Found as | As expected |",
                "|---|---|---|---|",
            ]
            for path, how, f, ok in scanner_rows:
                as_found = f"{f['type']}{' (decoded from base64)' if f.get('encoding') else ''}" if f else "skipped"
                lines.append(f"| {path} | {how} | {as_found} | {'yes' if ok else 'NO'} |")
        lines += [
            "",
            "## Real cluster checks",
            "",
            "Run `scripts/gke-check.ps1` with your own GKE test cluster to add a row here.",
            "",
            "| Provider | Date | Signature | Status | Cluster named |",
            "|---|---|---|---|---|",
            "| GKE | not run yet | | | |",
            "",
        ]
        return "\n".join(lines)
