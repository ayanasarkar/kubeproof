#!/usr/bin/env python3
"""KubeProof against a real Kubernetes API server.

Starts etcd and kube-apiserver (the same binaries a production cluster runs), creates real service
accounts, pods, RBAC and tokens, leaks the tokens into files, and runs the whole loop: the scanner
finds them, KubeProof proves and routes them, the real kubeproof-agent checks and kills them through
its own narrow RBAC, and KubeProof issues death certificates.

After every round it compares KubeProof's verdict with ground truth: does the API server itself still
accept the leaked token? Only this test harness ever uses the tokens, to establish that ground truth.
KubeProof never does.

There is no kubelet or controller manager, so pods never start and a deleted pod is not replaced.
Everything about tokens, RBAC, access reviews and deletions is the real API server's own behaviour.

    python e2e/real_cluster.py --assets <dir with etcd, kube-apiserver, kubectl> [--out e2e/RESULTS.md]
"""

import argparse
import base64
import datetime
import json
import os
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ISSUER = "https://kubernetes.default.svc.cluster.local"
APISERVER = "https://127.0.0.1:6443"
KUBEPROOF = "http://127.0.0.1:8000"
PROXY = "http://127.0.0.1:8001"
ADMIN_TOKEN = "e2e-admin-" + base64.b32encode(os.urandom(10)).decode().lower()
UNVERIFIED = ssl._create_unverified_context()  # the test API server's self-signed certificate
# Everything here is on this machine: never send it through an HTTP proxy.
for _var in ("NO_PROXY", "no_proxy"):
    os.environ[_var] = ",".join(filter(None, [os.environ.get(_var, ""), "127.0.0.1", "localhost"]))

processes = []


def log(message):
    print(f"[e2e] {message}", flush=True)


def run(args, check=True, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, **kwargs)
    if check and result.returncode != 0:
        raise SystemExit(f"command failed ({result.returncode}): {' '.join(map(str, args))}\n{result.stdout}\n{result.stderr}")
    return result


def start(args, logfile, **kwargs):
    handle = open(logfile, "w")
    process = subprocess.Popen(args, stdout=handle, stderr=subprocess.STDOUT, **kwargs)
    processes.append(process)
    return process


def stop_all():
    for process in reversed(processes):
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()


def wait_for(what, test, seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            if test():
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise SystemExit(f"timed out waiting for {what}")


def http(method, url, body=None, token=None, origin=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    if origin:
        request.add_header("Origin", origin)
    try:
        with urllib.request.urlopen(request, context=UNVERIFIED if url.startswith("https") else None, timeout=30) as answer:
            return answer.status, _body(answer.read().decode())
    except urllib.error.HTTPError as error:
        return error.code, _body(error.read().decode())


def _body(text):
    try:
        return json.loads(text) if text else None
    except ValueError:
        return text  # e.g. "ok" from /readyz


def kp(method, path, body=None):
    status, data = http(method, KUBEPROOF + "/api" + path, body, origin=KUBEPROOF)
    if status >= 400:
        raise SystemExit(f"KubeProof {method} {path} -> {status}: {data}")
    return data


# --- ground truth: what the real API server does with the leaked token -----------------------

def accepted(token):
    """Does the API server authenticate this token? (SelfSubjectReview: 201 yes, 401 no)"""
    status, _ = http("POST", APISERVER + "/apis/authentication.k8s.io/v1/selfsubjectreviews",
                     {"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"}, token=token)
    if status not in (200, 201, 401):
        raise SystemExit(f"unexpected status {status} from SelfSubjectReview")
    return status in (200, 201)


def can(token, verb, resource, namespace):
    status, data = http("POST", APISERVER + "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                        {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
                         "spec": {"resourceAttributes": {"verb": verb, "resource": resource, "namespace": namespace}}},
                        token=token)
    return status in (200, 201) and bool(data["status"].get("allowed"))


def truth(token, namespace="payments"):
    if not accepted(token):
        return "rejected"
    return "accepted" if can(token, "list", "pods", namespace) or can(token, "create", "pods", namespace) else "accepted, no rights"


# --- the cluster -----------------------------------------------------------------------------

def start_cluster(assets, work):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (work / "sa.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
    (work / "sa.pub").write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                                serialization.PublicFormat.SubjectPublicKeyInfo))
    (work / "tokens.csv").write_text(f'{ADMIN_TOKEN},e2e-admin,1,"system:masters"\n')

    log("starting etcd")
    start([str(assets / "etcd"), "--data-dir", str(work / "etcd"), "--listen-client-urls", "http://127.0.0.1:2379",
           "--advertise-client-urls", "http://127.0.0.1:2379", "--listen-peer-urls", "http://127.0.0.1:2380"],
          work / "etcd.log")
    log("starting kube-apiserver")
    start([str(assets / "kube-apiserver"), "--etcd-servers", "http://127.0.0.1:2379", "--secure-port", "6443",
           "--bind-address", "127.0.0.1", "--cert-dir", str(work / "certs"),
           "--service-account-issuer", ISSUER, "--api-audiences", ISSUER,
           "--service-account-key-file", str(work / "sa.pub"),
           "--service-account-signing-key-file", str(work / "sa.key"),
           "--authorization-mode", "RBAC", "--token-auth-file", str(work / "tokens.csv"),
           "--enable-bootstrap-token-auth", "--service-cluster-ip-range", "10.0.0.0/24"],
          work / "apiserver.log")
    wait_for("the API server", lambda: http("GET", APISERVER + "/readyz", token=ADMIN_TOKEN)[0] == 200, 90)

    kubeconfig = work / "admin.kubeconfig"
    write_kubeconfig(kubeconfig, ADMIN_TOKEN)
    return kubeconfig


def write_kubeconfig(path, token):
    path.write_text(json.dumps({
        "apiVersion": "v1", "kind": "Config", "current-context": "e2e",
        "clusters": [{"name": "e2e", "cluster": {"server": APISERVER, "insecure-skip-tls-verify": True}}],
        "users": [{"name": "e2e", "user": {"token": token}}],
        "contexts": [{"name": "e2e", "context": {"cluster": "e2e", "user": "e2e"}}],
    }))


class Kubectl:
    def __init__(self, binary, kubeconfig):
        self.binary, self.kubeconfig = str(binary), str(kubeconfig)

    def __call__(self, *args, stdin=None, check=True):
        return run([self.binary, "--kubeconfig", self.kubeconfig, *args], input=stdin, check=check).stdout.strip()

    def apply(self, objects):
        return self("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))

    def uid(self, kind, name, namespace):
        return self("get", kind, name, "-n", namespace, "-o", "jsonpath={.metadata.uid}")


def pod(name, service_account, owner=None):
    metadata = {"name": name, "namespace": "payments", "labels": {"app": "deployer"}}
    if owner:
        metadata["ownerReferences"] = [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": owner[0],
                                        "uid": owner[1], "controller": True}]
    return {"apiVersion": "v1", "kind": "Pod", "metadata": metadata,
            "spec": {"serviceAccountName": service_account,
                     "containers": [{"name": "app", "image": "registry.k8s.io/pause:3.9"}]}}


def build_workloads(k):
    log("creating the workloads that will leak credentials")
    k.apply([
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "payments"}},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "owner-proof", "namespace": "default"}},
    ])
    k.apply([
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": "payments"}}
        for name in ("deployer", "ci-bot", "idle-bot")
    ] + [
        # A plain Role: the built-in "edit" role is filled in by the controller manager, which this test has not.
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "deploy", "namespace": "payments"},
         "rules": [{"apiGroups": [""], "resources": ["pods", "secrets", "configmaps"], "verbs": ["get", "list", "create", "delete"]},
                   {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get", "list", "create", "update"]}]},
    ] + [
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
         "metadata": {"name": name + "-deploy", "namespace": "payments"},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "deploy"},
         "subjects": [{"kind": "ServiceAccount", "name": name, "namespace": "payments"}]}
        for name in ("deployer", "ci-bot")
    ] + [
        {"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": {"name": "deployer-6b7f9c", "namespace": "payments"},
         "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "deployer"}},
                  "template": {"metadata": {"labels": {"app": "deployer"}},
                               "spec": {"serviceAccountName": "deployer",
                                        "containers": [{"name": "app", "image": "registry.k8s.io/pause:3.9"}]}}}},
    ])
    rs_uid = k.uid("replicaset", "deployer-6b7f9c", "payments")
    k.apply([pod("deployer-6b7f9c-x2k4q", "deployer", ("deployer-6b7f9c", rs_uid)), pod("debug-shell", "deployer")])


SCENARIOS = [
    # name, file, how the token is made, what it is
    ("managed-pod", "ci/deploy.env", ["deployer", "--bound-object-kind", "Pod", "--bound-object-name", "deployer-6b7f9c-x2k4q"],
     "Token bound to a pod that a ReplicaSet manages; the identity can read Secrets and create pods"),
    ("bare-pod", "notes/debug-session.txt", ["deployer", "--bound-object-kind", "Pod", "--bound-object-name", "debug-shell"],
     "Token bound to a bare pod (nothing would restart it)"),
    ("service-account", ".github/ci.env", ["ci-bot"],
     "Token of a service account (no bound object); same rights"),
    ("no-rights", "scripts/old-cron.env", ["idle-bot"],
     "Token of a service account that no role is bound to"),
]


def leak_tokens(k, leak_dir):
    tokens = {}
    for name, file, args, _ in SCENARIOS:
        token = k("create", "token", *args, "-n", "payments", "--duration", "24h")
        path = leak_dir / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"# committed by mistake\nKUBE_TOKEN={token}\n")
        tokens[name] = token
    return tokens


# --- KubeProof -------------------------------------------------------------------------------

def start_kubeproof(work, jwks_file):
    backend = work / "backend"
    shutil.copytree(REPO / "backend", backend, ignore=shutil.ignore_patterns("db.sqlite3", "__pycache__", ".env", ".venv"))
    env = {**os.environ, "KUBEPROOF_NO_DOTENV": "1", "LOCAL_JWKS_FILE": str(jwks_file), "LOCAL_JWKS_ISSUER": ISSUER,
           "DEAD_CONFIRM_SECONDS": "0", "AGENT_RECHECK_SECONDS": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    run([sys.executable, "manage.py", "migrate", "-v0"], cwd=backend, env=env)
    log("starting KubeProof")
    start([sys.executable, "manage.py", "runserver", "127.0.0.1:8000", "--noreload"], work / "kubeproof.log", cwd=backend, env=env)
    wait_for("KubeProof", lambda: http("GET", KUBEPROOF + "/api/health/")[0] == 200, 60)


def register_cluster(k):
    challenge = kp("POST", "/registry/challenge/")
    proof = k("create", "token", "owner-proof", "-n", "default", "--audience", challenge["audience"], "--duration", "10m")
    cluster = kp("POST", "/registry/", {"owner_name": "Acme Payments", "contact": "security@acme.example",
                                        "nonce": challenge["nonce"], "method": "token", "proof": proof})
    log(f"registered cluster {cluster['id']} by proof of control")
    return cluster["id"]


def findings_by_scenario():
    found = {}
    for item in kp("GET", "/findings/"):
        sources = " ".join(item.get("sources") or [])
        for name, file, _, _ in SCENARIOS:
            if file in sources:
                found[name] = item
    return found


# --- the run ---------------------------------------------------------------------------------

DEAD = {"dead"}
CONFIRM_SECONDS = 15  # KubeProof's default OWNER_DEAD_CONFIRM_SECONDS, left as it ships


def compare(kubeproof, ground, pending=False):
    """Does KubeProof's verdict agree with the API server? The one unforgivable error is a false 'dead'."""
    if kubeproof in DEAD:
        return "ok" if ground == "rejected" else "FALSE DEAD"
    if ground == "rejected":
        # Seen dead once, waiting out Kubernetes' login cache before saying so: cautious, not wrong.
        return "ok (confirming)" if pending else "MISSED DEATH"
    if kubeproof == "defanged":
        return "ok" if ground == "accepted, no rights" else "WRONG (has rights)"
    if kubeproof in ("live", "live_unrevocable", "possibly_live"):
        return "ok"
    return "UNKNOWN"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--assets", required=True, type=Path, help="folder with etcd, kube-apiserver and kubectl")
    parser.add_argument("--out", type=Path, default=REPO / "e2e" / "RESULTS.md")
    parser.add_argument("--keep", action="store_true", help="keep the working folder")
    args = parser.parse_args()

    work = Path(tempfile.mkdtemp(prefix="kubeproof-e2e-"))
    bin_dir = work / "bin"
    bin_dir.mkdir()
    log(f"working in {work}")
    try:
        run(["go", "build", "-o", str(bin_dir / "kubeproof-agent"), "."], cwd=REPO / "agent")
        run(["go", "build", "-o", str(bin_dir / "kubeproof-scan"), "."], cwd=REPO / "scanner")
        agent_bin, scan_bin = str(bin_dir / "kubeproof-agent"), str(bin_dir / "kubeproof-scan")

        admin = Kubectl(args.assets / "kubectl", start_cluster(args.assets, work))
        version = json.loads(admin("version", "-o", "json"))["serverVersion"]["gitVersion"]
        log(f"API server {version} is up")

        log("installing the agent's read-only manifest, unchanged from deploy/agent")
        admin("apply", "-f", str(REPO / "deploy" / "agent" / "kubeproof-agent.yaml"))
        build_workloads(admin)
        leak_dir = work / "leaked-repo"
        tokens = leak_tokens(admin, leak_dir)

        jwks = work / "jwks.json"
        jwks.write_text(admin("get", "--raw", "/openid/v1/jwks"))
        start_kubeproof(work, jwks)
        cluster_id = register_cluster(admin)

        enrollment = kp("POST", f"/registry/{cluster_id}/agents/enrollment/")
        agent_config = work / "agent.json"
        run([agent_bin, "enroll", "-server", KUBEPROOF, "-code", enrollment["code"], "-out", str(agent_config),
             "-name", "e2e", "-allow-kill"])

        # The agent reaches the API server only with its own service account, so every check and
        # kill below runs with exactly the rights the manifests grant.
        agent_token = admin("create", "token", "kubeproof-agent", "-n", "kubeproof", "--duration", "2h")
        agent_kubeconfig = work / "agent.kubeconfig"
        write_kubeconfig(agent_kubeconfig, agent_token)
        start([str(args.assets / "kubectl"), "--kubeconfig", str(agent_kubeconfig), "proxy", "--port", "8001"], work / "proxy.log")
        wait_for("kubectl proxy", lambda: urllib.request.urlopen(PROXY + "/version", timeout=5).status == 200, 30)

        log("the leak is found")
        scan = run([scan_bin, "-send", "-api", KUBEPROOF + "/api", str(leak_dir)], check=False)
        if scan.returncode != 1:
            raise SystemExit(f"scanner should report findings (exit 1), got {scan.returncode}\n{scan.stdout}\n{scan.stderr}")

        rounds, problems = [], []

        def round_(title, wait=1.5):
            time.sleep(wait)  # past AGENT_RECHECK_SECONDS, so every open finding is checked again
            started = datetime.datetime.now(datetime.timezone.utc).isoformat()
            out = run([agent_bin, "once", "-config", str(agent_config), "-k8s-url", PROXY, "-allow-kill"], check=False)
            if out.returncode != 0:
                raise SystemExit(f"agent failed: {out.stdout}\n{out.stderr}")
            found = findings_by_scenario()
            rows = []
            for name, _, _, _ in SCENARIOS:
                f = found.get(name)
                if f is None:
                    problems.append(f"{title}: no finding for {name}")
                    continue
                detail = kp("GET", f"/findings/{f['id']}/")
                ground = truth(tokens[name])
                verdict = detail["liveness"]
                this_round = [e for e in detail.get("events") or [] if e.get("created_at", "") >= started]
                acted = [e for e in this_round if e.get("kind") in ("killed", "kill_refused")]
                checked = [e for e in this_round if e.get("kind") in ("agent_report", "agent_checked")]
                last_event = (acted or checked or [None])[-1]
                outcome = compare(verdict, ground, bool(detail.get("pending")))
                if not outcome.startswith("ok"):
                    problems.append(f"{title}: {name}: KubeProof said {verdict}, API server {ground}")
                if detail.get("pending") and verdict != "dead":
                    verdict += " (dead once, confirming)"
                rows.append({"scenario": name, "verdict": verdict, "source": detail.get("liveness_source"),
                             "action": (last_event or {}).get("kind", "-"), "truth": ground, "outcome": outcome,
                             "reason": ((acted[-1]["detail"] if acted else None) or (detail.get("liveness_reasons") or [""])[0]),
                             "certificate": detail.get("certificate")})
            rounds.append((title, rows))
            log(f"{title}: " + ", ".join(f"{r['scenario']}={r['verdict']}/{r['truth']}" for r in rows))
            return {r["scenario"]: r for r in rows}

        before = {name: truth(token) for name, token in tokens.items()}
        for name, ground in before.items():
            if ground == "rejected":
                problems.append(f"before: the API server rejected {name} before anything happened")

        confirm_wait = CONFIRM_SECONDS + 1
        round_("1. Policy: check and report")
        kp("PATCH", f"/registry/{cluster_id}/", {"kill_policy": "kill_safe"})
        round_("2. Policy: kill when safe, but the kill add-on is not installed")
        admin("apply", "-f", str(REPO / "deploy" / "agent" / "kill-addon.yaml"))
        round_("3. Kill add-on installed: the agent kills what is safe to kill")
        round_(f"3b. {confirm_wait} seconds later: the agent confirms", wait=confirm_wait)
        admin("delete", "serviceaccount", "ci-bot", "-n", "payments")
        for f in findings_by_scenario().values():
            kp("POST", f"/findings/{f['id']}/recheck/")
        round_("4. The owner follows the kill plan: deletes the ci-bot service account")
        fourth = round_(f"4b. {confirm_wait} seconds later: the agent confirms", wait=confirm_wait)

        # Certificates: valid offline, and a tampered copy fails.
        cert_checks = []
        for name, row in fourth.items():
            if row["verdict"] != "dead":
                continue
            public_id = (row["certificate"] or {}).get("public_id")
            if not public_id:
                problems.append(f"{name}: dead but no certificate")
                continue
            cert = kp("GET", f"/certificates/{public_id}/")
            path = work / f"{name}.certificate.json"
            path.write_text(json.dumps(cert))
            ok = run([agent_bin, "verify", "-server", KUBEPROOF, str(path)], check=False).returncode == 0
            payload = cert["envelope"]["payload"]
            cert["envelope"]["payload"] = ("A" if payload[0] != "A" else "B") + payload[1:]
            path.write_text(json.dumps(cert))
            tampered_rejected = run([agent_bin, "verify", "-server", KUBEPROOF, str(path)], check=False).returncode != 0
            cert_checks.append((name, ok, tampered_rejected))
            if not ok or not tampered_rejected:
                problems.append(f"{name}: certificate valid={ok}, tampered rejected={tampered_rejected}")

        ledger = kp("GET", "/ledger/verify/")
        if not ledger.get("ok"):
            problems.append(f"ledger does not verify: {ledger}")

        write_results(args.out, version, before, rounds, cert_checks, ledger, problems)
        log(f"results written to {args.out}")
        if problems:
            log("PROBLEMS:\n  " + "\n  ".join(problems))
            return 1
        log("all verdicts agree with the API server")
        return 0
    finally:
        stop_all()
        if args.keep:
            log(f"kept {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)


def write_results(out, version, before, rounds, cert_checks, ledger, problems):
    comparisons = sum(len(rows) for _, rows in rounds)
    agree = sum(1 for _, rows in rounds for r in rows if r["outcome"].startswith("ok"))
    false_dead = sum(1 for _, rows in rounds for r in rows if r["outcome"] == "FALSE DEAD")
    lines = [
        "# KubeProof against a real Kubernetes API server",
        "",
        f"Generated by `e2e/real_cluster.py` on {datetime.date.today().isoformat()} against kube-apiserver {version}.",
        "Real service accounts, pods, RBAC, tokens and deletions. The agent runs with only the rights in",
        "`deploy/agent/`. Ground truth is what the API server itself does with each leaked token; only this",
        "test harness uses the tokens to find that out, never KubeProof.",
        "",
        "There is no kubelet or controller manager: pods never start, and a deleted pod is not replaced.",
        "",
        "What this test found: the API server keeps accepting a token for about 10 seconds after its pod or",
        "service account is deleted, because it caches successful logins. So KubeProof calls an owner-confirmed",
        f"death only after a second check at least {CONFIRM_SECONDS} seconds later (`OWNER_DEAD_CONFIRM_SECONDS`).",
        "",
        "## Summary",
        "",
        "| | Result |",
        "|---|---|",
        f"| Verdicts that agree with the API server | **{agree} of {comparisons}** |",
        f"| Of those, deaths seen once and still being confirmed (not yet claimed) | {sum(1 for _, rows in rounds for r in rows if r['outcome'] == 'ok (confirming)')} |",
        f"| Live credentials called dead | **{false_dead}** |",
        f"| Death certificates valid offline, and tampered copies rejected | **{sum(1 for c in cert_checks if c[1] and c[2])} of {len(cert_checks)}** |",
        f"| Ledger hash chain verifies | **{'yes' if ledger.get('ok') else 'NO'}** ({ledger.get('length')} entries) |",
        "",
        "## Scenarios",
        "",
        "| Scenario | What leaked | API server before |",
        "|---|---|---|",
    ]
    for name, file, _, what in SCENARIOS:
        lines.append(f"| `{name}` | {what} (in `{file}`) | {before[name]} |")
    for title, rows in rounds:
        lines += ["", f"## {title}", "", "| Scenario | KubeProof | Source | Last agent event | API server | Agrees |",
                  "|---|---|---|---|---|---|"]
        for r in rows:
            lines.append(f"| `{r['scenario']}` | {r['verdict']} | {r['source']} | {r['action']} | {r['truth']} | {r['outcome']} |")
        lines += [""] + [f"- `{r['scenario']}`: {r['reason']}" for r in rows if r["reason"]]
    if problems:
        lines += ["", "## Problems", ""] + [f"- {p}" for p in problems]
    out.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
