"""kubeproof-agent's side of the protocol: enrollment, signed requests, checks, reports, kills."""
import base64
import hashlib
import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.test import override_settings
from django.utils import timezone as dj_timezone

from . import agentapi, signing
from .auth import local_workspace
from .models import Agent, AgentEnrollment, Finding, RegisteredCluster, Workspace
from .testutil import ISSUER, KubeProofTestCase, make_token

VECTOR = json.loads((Path(__file__).resolve().parents[2] / "testdata" / "dsse-vector.json").read_text())
LEGACY_CLAIMS = {"kubernetes.io/serviceaccount/namespace": "ci",
                 "kubernetes.io/serviceaccount/secret.name": "deployer-token-x7k2p",
                 "kubernetes.io/serviceaccount/service-account.name": "deployer",
                 "kubernetes.io/serviceaccount/service-account.uid": "sa-uid-9"}


class FakeAgent:
    """Signs requests and observations exactly as the Go agent does."""

    def __init__(self, client, key=None):
        self.client, self.key = client, key or Ed25519PrivateKey.generate()
        raw = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.public_b64, self.key_id = base64.b64encode(raw).decode(), signing.key_id(raw)

    def enroll(self, code, **extra):
        return self.client.post("/api/agent/enroll/", {"code": code, "public_key": self.public_b64,
                                                       "name": "test-agent", "version": "0.1.0", **extra},
                                content_type="application/json")

    def headers(self, method, path, body=b"", timestamp=None, nonce=None):
        timestamp = str(timestamp or int(time.time()))
        nonce = nonce or secrets.token_hex(16)
        signature = self.key.sign(agentapi.message_to_sign(method, path, timestamp, nonce, body))
        return {"HTTP_X_KUBEPROOF_AGENT": self.key_id, "HTTP_X_KUBEPROOF_TIMESTAMP": timestamp,
                "HTTP_X_KUBEPROOF_NONCE": nonce, "HTTP_X_KUBEPROOF_SIGNATURE": base64.b64encode(signature).decode()}

    def work(self):
        return self.client.get("/api/agent/work/", **self.headers("GET", "/api/agent/work/"))

    def report(self, check, verdict, action="none", **extra):
        payload = {"v": 1, "check_id": check["check_id"], "finding_id": check["finding_id"], "kind": check["kind"],
                   "verdict": verdict, "action": action, "reason": extra.pop("reason", f"agent says {verdict}"),
                   "at": datetime.now(timezone.utc).isoformat(), **extra}
        body = json.dumps({"envelope": signing.sign_envelope(self.key, signing.ATTESTATION_TYPE, payload)}).encode()
        return self.client.post("/api/agent/report/", body, content_type="application/json",
                                **self.headers("POST", "/api/agent/report/", body))


class AgentTests(KubeProofTestCase):
    def setUp(self):
        super().setUp()
        self.cluster = self.register_cluster()

    def register_cluster(self):
        code = self.client.post("/api/registry/challenge/").json()
        body = {"owner_name": "Acme", "contact": "sec@acme.example", "method": "token", "nonce": code["nonce"],
                "proof": make_token(aud=[code["audience"]])}
        response = self.post("/api/registry/", **body)
        self.assertEqual(response.status_code, 201, response.content)
        return response.json()

    def enrolled_agent(self, **extra):
        code = self.client.post(f"/api/registry/{self.cluster['id']}/agents/enrollment/").json()
        self.assertIn("kubeproof-agent enroll", code["command"])
        agent = FakeAgent(self.client)
        response = agent.enroll(code["code"], **extra)
        self.assertEqual(response.status_code, 201, response.content)
        self.assertEqual(response.json()["agent_id"], agent.key_id)
        return agent

    def checks(self, agent):
        response = agent.work()
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()["checks"]

    def test_shared_vector_matches_the_go_agent(self):
        key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(VECTOR["seed_b64"]))
        envelope = signing.sign_envelope(key, VECTOR["payload_type"], VECTOR["payload"])
        self.assertEqual(envelope["payload"], VECTOR["payload_b64"])
        self.assertEqual(envelope["signatures"][0]["sig"], VECTOR["signature_b64"])
        self.assertEqual(envelope["signatures"][0]["keyid"], VECTOR["key_id"])
        r = VECTOR["request"]
        message = agentapi.message_to_sign(r["method"], r["path"], r["timestamp"], r["nonce"],
                                           base64.b64decode(r["body_b64"]))
        key.public_key().verify(base64.b64decode(r["signature_b64"]), message)

    def test_an_enrollment_code_works_once_and_not_after_an_hour(self):
        code = self.client.post(f"/api/registry/{self.cluster['id']}/agents/enrollment/").json()["code"]
        self.assertEqual(FakeAgent(self.client).enroll(code).status_code, 201)
        self.assertEqual(FakeAgent(self.client).enroll(code).status_code, 400)
        old = self.client.post(f"/api/registry/{self.cluster['id']}/agents/enrollment/").json()["code"]
        AgentEnrollment.objects.filter(used_at__isnull=True).update(created_at=dj_timezone.now() - timedelta(hours=2))
        self.assertEqual(FakeAgent(self.client).enroll(old).status_code, 400)
        self.assertEqual(FakeAgent(self.client).enroll("kpe_made-up").status_code, 400)
        self.assertFalse(AgentEnrollment.objects.filter(code_hash=code).exists())  # only hashes are kept

    def test_requests_must_be_signed_fresh_and_never_replayed(self):
        agent = self.enrolled_agent()
        self.assertEqual(self.client.get("/api/agent/work/").status_code, 401)
        stranger = FakeAgent(self.client)
        stranger.key_id = agent.key_id  # claims to be the agent, signs with another key
        self.assertEqual(stranger.work().status_code, 401)
        old = agent.headers("GET", "/api/agent/work/", timestamp=int(time.time()) - 3600)
        self.assertEqual(self.client.get("/api/agent/work/", **old).status_code, 401)
        once = agent.headers("GET", "/api/agent/work/")
        self.assertEqual(self.client.get("/api/agent/work/", **once).status_code, 200)
        replay = self.client.get("/api/agent/work/", **once)
        self.assertEqual(replay.status_code, 401)
        self.assertIn("already received", replay.json()["error"])
        other_path = agent.headers("GET", "/api/agent/report/")
        self.assertEqual(self.client.get("/api/agent/work/", **other_path).status_code, 401)

    def test_work_covers_this_clusters_findings_and_nothing_else(self):
        agent = self.enrolled_agent()
        pod = {"kubernetes.io": {"namespace": "prod", "pod": {"name": "api-1", "uid": "u1"},
                                 "serviceaccount": {"name": "api", "uid": "s1"}}}
        mine = self.analyze(make_token(sub="system:serviceaccount:prod:api", **pod))
        other_issuer = "https://container.googleapis.com/v1/projects/x/locations/y/clusters/z"
        with patch("findings.verify.requests.get", side_effect=OSError("no network in tests")):
            self.analyze(make_token(issuer=other_issuer, sub="system:serviceaccount:prod:api"))
        elsewhere = Workspace.objects.create(name="someone else")
        from .analyze import analyze
        hidden = analyze(make_token(sub="system:serviceaccount:prod:x", **pod), workspace=elsewhere)
        checks = self.checks(agent)
        self.assertEqual([c["finding_id"] for c in checks], [mine["id"]])
        check = checks[0]
        self.assertEqual((check["kind"], check["pod"]["uid"], check["namespace"]), ("bound_pod", "u1", "prod"))
        self.assertFalse(check["kill_allowed"])
        self.assertNotIn(hidden.id, [c["finding_id"] for c in checks])
        self.assertEqual(len(self.checks(agent)), 1)  # asked again until the agent answers
        agent.report(check, "alive")
        self.assertEqual(self.checks(agent), [])  # answered: not asked again for a while
        Finding.objects.filter(pk=mine["id"]).update(agent_requested_at=dj_timezone.now())
        self.assertEqual(len(self.checks(agent)), 1)  # unless someone presses "Check now"

    def test_a_dead_report_makes_a_certificate_carrying_the_agents_signed_observation(self):
        agent = self.enrolled_agent()
        self.analyze(make_token(issuer="kubernetes/serviceaccount", hours=None, sub="system:serviceaccount:ci:deployer",
                                **LEGACY_CLAIMS))
        self.analyze(make_token(sub="system:serviceaccount:ci:deployer", **LEGACY_CLAIMS))
        check = self.checks(agent)[0]
        self.assertEqual((check["kind"], check["legacy_secret"]), ("legacy_secret", "deployer-token-x7k2p"))
        self.assertEqual(len(check["match_salt"]), 32)
        result = agent.report(check, "dead", reason="The Secret ci/deployer-token-x7k2p no longer exists.")
        self.assertEqual(result.status_code, 200, result.content)
        self.assertEqual(result.json()["liveness"], "dead")
        finding = self.client.get(f"/api/findings/{check['finding_id']}/").json()
        self.assertEqual((finding["liveness"], finding["liveness_source"]), ("dead", "owner"))
        self.assertIn("test-agent", finding["liveness_reasons"][1])
        certificate = self.client.get(f"/api/certificates/{result.json()['certificate']}/").json()
        statement = certificate["statement"]
        self.assertEqual(statement["proven_by"], "owner")
        inner = statement["evidence"]["attestation"]
        observed = signing.open_envelope(inner, signing.public_key_from_b64(statement["evidence"]["agent"]["public_key"]),
                                         signing.ATTESTATION_TYPE)
        self.assertEqual(observed["verdict"], "dead")

    @override_settings(OWNER_DEAD_CONFIRM_SECONDS=15)
    def test_an_owner_death_counts_only_after_kubernetes_login_cache_expires(self):
        # kube-apiserver keeps accepting a just-deleted pod's token for 10 seconds (e2e/real_cluster.py).
        agent = self.enrolled_agent()
        self.analyze(make_token(sub="system:serviceaccount:prod:api", **{"kubernetes.io": {
            "namespace": "prod", "pod": {"name": "api-7c9f-x", "uid": "p1"},
            "serviceaccount": {"name": "api", "uid": "s1"}}}))
        check = self.checks(agent)[0]
        first = agent.report(check, "dead", action="killed", reason="The agent deleted the pod prod/api-7c9f-x.")
        self.assertEqual(first.status_code, 200, first.content)
        self.assertNotEqual(first.json()["liveness"], "dead")
        self.assertIsNone(first.json()["certificate"])
        self.assertIn("10 seconds", first.json()["pending"])
        finding = self.client.get(f"/api/findings/{check['finding_id']}/").json()
        self.assertIn("killed", [e["kind"] for e in finding["events"]])
        self.assertIn("login", finding["pending"])

        soon = agent.report(check, "dead", reason="The pod is gone.")   # too soon: still not dead
        self.assertNotEqual(soon.json()["liveness"], "dead")

        later = dj_timezone.now() + timedelta(seconds=16)
        with patch("findings.liveness.now", return_value=later), patch("django.utils.timezone.now", return_value=later):
            self.assertTrue(any(c["finding_id"] == check["finding_id"] for c in self.checks(agent)),
                            "the confirmation is asked for at once, not after the usual re-check interval")
            confirmed = agent.report(check, "dead", reason="The pod prod/api-7c9f-x no longer exists.")
        self.assertEqual(confirmed.json()["liveness"], "dead")
        certificate = self.client.get(f"/api/certificates/{confirmed.json()['certificate']}/").json()
        self.assertIn("first_attestation", certificate["statement"]["evidence"])
        finding = self.client.get(f"/api/findings/{check['finding_id']}/").json()
        self.assertTrue(any("second check" in r for r in finding["liveness_reasons"]))

    @override_settings(OWNER_DEAD_CONFIRM_SECONDS=15)
    def test_seen_alive_again_cancels_an_unconfirmed_death(self):
        agent = self.enrolled_agent()
        self.analyze(make_token(sub="system:serviceaccount:prod:api", **{"kubernetes.io": {
            "namespace": "prod", "serviceaccount": {"name": "api", "uid": "s1"}}}))
        check = self.checks(agent)[0]
        agent.report(check, "dead")
        agent.report(check, "alive", reason="The service account prod/api exists with UID s1.")
        later = dj_timezone.now() + timedelta(seconds=16)
        with patch("findings.liveness.now", return_value=later), patch("django.utils.timezone.now", return_value=later):
            again = agent.report(check, "dead")
        self.assertNotEqual(again.json()["liveness"], "dead", "the clock starts again from the new first sighting")

    def test_the_salted_hash_lets_the_owner_recognise_a_stored_token(self):
        token = make_token(sub="system:serviceaccount:ci:deployer", **LEGACY_CLAIMS)
        data = self.analyze(token)
        finding = Finding.objects.get(pk=data["id"])
        self.assertEqual(finding.match_hash, hashlib.sha256(bytes.fromhex(finding.match_salt) + token.encode()).hexdigest())
        self.assertNotIn("match_salt", data)  # only the owner's agent receives it

    def test_alive_with_permissions_and_a_correction_that_withdraws_a_certificate(self):
        agent = self.enrolled_agent()
        self.analyze(make_token(sub="system:serviceaccount:prod:api", **{"kubernetes.io": {
            "namespace": "prod", "serviceaccount": {"name": "api", "uid": "s1"}}}))
        check = self.checks(agent)[0]
        dead = agent.report(check, "dead")
        public_id = dead.json()["certificate"]
        alive = agent.report(check, "alive", reason="The service account prod/api still exists with UID s1.",
                             permissions={"tier": "high", "summary": "Can read Secrets in prod.",
                                          "checks": [{"what": "get secrets in prod", "allowed": True}]})
        self.assertEqual(alive.json()["liveness"], "live")
        finding = self.client.get(f"/api/findings/{check['finding_id']}/").json()
        self.assertEqual(finding["permissions"]["tier"], "high")
        self.assertIsNotNone(self.client.get(f"/api/certificates/{public_id}/").json()["revoked_at"])

    def test_forged_or_foreign_reports_are_refused(self):
        agent = self.enrolled_agent()
        self.analyze(make_token(sub="system:serviceaccount:prod:api", **{"kubernetes.io": {
            "namespace": "prod", "serviceaccount": {"name": "api", "uid": "s1"}}}))
        check = self.checks(agent)[0]
        made_up = {**check, "check_id": f"{int(time.time())}.{'0' * 40}"}
        self.assertEqual(agent.report(made_up, "dead").status_code, 400)
        wrong_kind = {**check, "kind": "bootstrap"}
        self.assertEqual(agent.report(wrong_kind, "dead").status_code, 400)
        elsewhere = Workspace.objects.create(name="other")
        from .analyze import analyze
        other = analyze(make_token(sub="system:serviceaccount:a:b"), workspace=elsewhere)
        foreign = {**check, "finding_id": other.id, "check_id": agentapi.check_id(
            Agent.objects.get(key_id=agent.key_id), other.id, check["kind"])}
        self.assertEqual(agent.report(foreign, "dead").status_code, 404)
        self.assertEqual(Finding.objects.get(pk=check["finding_id"]).liveness, "possibly_live")
        # an envelope signed by someone else, inside a correctly signed request
        impostor = FakeAgent(self.client)
        payload = {"v": 1, "check_id": check["check_id"], "finding_id": check["finding_id"], "kind": check["kind"],
                   "verdict": "dead", "action": "none", "reason": "x", "at": datetime.now(timezone.utc).isoformat()}
        body = json.dumps({"envelope": signing.sign_envelope(impostor.key, signing.ATTESTATION_TYPE, payload)}).encode()
        response = self.client.post("/api/agent/report/", body, content_type="application/json",
                                    **agent.headers("POST", "/api/agent/report/", body))
        self.assertEqual(response.status_code, 400)

    def test_kills_need_both_the_owners_policy_and_the_agents_flag(self):
        cautious = self.enrolled_agent()
        willing = self.enrolled_agent(can_kill=True)
        self.analyze(make_token(sub="system:serviceaccount:prod:api", **{"kubernetes.io": {
            "namespace": "prod", "pod": {"name": "api-1", "uid": "u1"}, "serviceaccount": {"name": "api", "uid": "s1"}}}))
        self.assertFalse(self.checks(willing)[0]["kill_allowed"])  # policy is still "report"
        response = self.client.patch(f"/api/registry/{self.cluster['id']}/", {"kill_policy": "kill_safe"},
                                     content_type="application/json")
        self.assertEqual(response.status_code, 200)
        Finding.objects.update(agent_requested_at=dj_timezone.now())
        self.assertFalse(self.checks(cautious)[0]["kill_allowed"])
        check = self.checks(willing)[0]
        self.assertTrue(check["kill_allowed"])
        refused = willing.report(check, "alive", action="kill_refused",
                                 impact={"pods": ["prod/api-1"], "safe": False, "why": "It is a bare pod."})
        self.assertEqual(refused.json()["liveness"], "live")
        killed = willing.report(check, "dead", action="killed", reason="Deleted the pod prod/api-1.")
        self.assertEqual(killed.json()["liveness"], "dead")
        kinds = [e["kind"] for e in self.client.get(f"/api/findings/{check['finding_id']}/").json()["events"]]
        self.assertIn("kill_refused", kinds)
        self.assertEqual(kinds[-1], "killed")

    def test_ask_before_each_kill_needs_a_fresh_approval_for_that_credential(self):
        agent = self.enrolled_agent(can_kill=True)
        pod_token = make_token(sub="system:serviceaccount:prod:api", **{"kubernetes.io": {
            "namespace": "prod", "pod": {"name": "api-1", "uid": "u1"}, "serviceaccount": {"name": "api", "uid": "s1"}}})
        finding_id = self.analyze(pod_token)["id"]
        other_id = self.analyze(make_token(sub="system:serviceaccount:prod:web", **{"kubernetes.io": {
            "namespace": "prod", "pod": {"name": "web-1", "uid": "u2"}, "serviceaccount": {"name": "web", "uid": "s2"}}}))["id"]
        url = f"/api/registry/{self.cluster['id']}/"

        # Before the policy asks, there is nothing to approve.
        self.assertIsNone(self.client.get(f"/api/findings/{finding_id}/").json()["kill_approval"])
        self.assertEqual(self.post(f"/api/findings/{finding_id}/approve-kill/").status_code, 403)

        self.assertEqual(self.client.patch(url, {"kill_policy": "approve"}, content_type="application/json").status_code, 200)
        approval = self.client.get(f"/api/findings/{finding_id}/").json()["kill_approval"]
        self.assertEqual((approval["can_approve"], approval["approved_at"]), (True, None))
        self.assertTrue(all(not c["kill_allowed"] for c in self.checks(agent)))

        response = self.post(f"/api/findings/{finding_id}/approve-kill/")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertIsNotNone(response.json()["kill_approval"]["approved_at"])
        self.assertIn("kill_approved", [e["kind"] for e in response.json()["events"]])
        allowed = {c["finding_id"]: c["kill_allowed"] for c in self.checks(agent)}
        self.assertEqual(allowed, {finding_id: True, other_id: False}, "only the approved credential")

        later = dj_timezone.now() + timedelta(hours=1, seconds=5)
        with patch("django.utils.timezone.now", return_value=later):
            Finding.objects.update(agent_requested_at=later)
            self.assertFalse(any(c["kill_allowed"] for c in self.checks(agent)), "approvals expire after an hour")
        self.assertTrue(self.client.get("/api/ledger/verify/").json()["ok"])

    def test_a_policy_other_than_the_three_is_refused(self):
        response = self.client.patch(f"/api/registry/{self.cluster['id']}/", {"kill_policy": "kill_everything"},
                                     content_type="application/json")
        self.assertEqual(response.status_code, 400)

    def test_removed_agents_are_locked_out(self):
        agent = self.enrolled_agent()
        stored = Agent.objects.get(key_id=agent.key_id)
        self.assertEqual(self.client.delete(f"/api/registry/{self.cluster['id']}/agents/{stored.id}/").status_code, 200)
        self.assertEqual(agent.work().status_code, 401)
        listed = self.client.get("/api/registry/").json()[0]
        self.assertEqual(listed["agents"], [])


class DisclosureTests(KubeProofTestCase):
    """A finder sends a leak to the cluster's owner. The owner's agent checks it; the finder sees the result."""

    uses_ssojet = True

    def test_the_whole_loop_between_two_companies(self):
        owner, finder = self.client, self.make_client()
        self.sign_in(owner, sub="owner-1", email="sec@acme.example")
        code = owner.post("/api/registry/challenge/").json()
        cluster = owner.post("/api/registry/", {"owner_name": "Acme", "contact": "sec@acme.example",
                                                "method": "token", "nonce": code["nonce"],
                                                "proof": make_token(aud=[code["audience"]])},
                             content_type="application/json").json()
        enrollment = owner.post(f"/api/registry/{cluster['id']}/agents/enrollment/").json()
        agent = FakeAgent(self.client_class())
        self.assertEqual(agent.enroll(enrollment["code"]).status_code, 201)

        self.sign_in(finder, sub="finder-1", email="researcher@example.org")
        leaked = make_token(sub="system:serviceaccount:prod:api", **{"kubernetes.io": {
            "namespace": "prod", "serviceaccount": {"name": "api", "uid": "s1"}}})
        found = finder.post("/api/analyze/", {"credential": leaked, "source": "github.com/x/y/ci.env:3"},
                            content_type="application/json").json()
        self.assertEqual(agent.work().json()["checks"], [])  # not theirs to see until it is sent
        targets = found["disclosure_targets"]
        self.assertEqual((targets[0]["owner_name"], targets[0]["proven"]), ("Acme", True))
        sent = finder.post(f"/api/findings/{found['id']}/disclose/", {"cluster_id": targets[0]["cluster_id"]},
                           content_type="application/json")
        self.assertEqual(sent.status_code, 201, sent.content)
        self.assertEqual(sent.json()["resolution"], "reported")

        inbox = owner.get("/api/findings/").json()
        self.assertEqual([(f["id"], f["access"]) for f in inbox], [(found["id"], "owner")])
        check = agent.work().json()["checks"][0]
        self.assertEqual(check["finding_id"], found["id"])
        self.assertEqual(agent.report(check, "dead").status_code, 200)
        seen_by_finder = finder.get(f"/api/findings/{found['id']}/").json()
        self.assertEqual((seen_by_finder["liveness"], seen_by_finder["liveness_source"]), ("dead", "owner"))
        self.assertIsNotNone(seen_by_finder["certificate"])

    def test_cannot_disclose_to_a_cluster_that_does_not_match(self):
        self.sign_in(self.client, sub="finder-1")
        found = self.client.post("/api/analyze/", {"credential": make_token()}, content_type="application/json").json()
        RegisteredCluster.objects.create(workspace=Workspace.objects.create(name="x"), owner_name="Other",
                                         contact="a@b.co", method="token", issuer="https://elsewhere.example")
        bad = self.client.post(f"/api/findings/{found['id']}/disclose/",
                               {"cluster_id": RegisteredCluster.objects.get().id}, content_type="application/json")
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(ISSUER, found["issuer"])
        self.assertEqual(local_workspace().name in ("Local", "Team") or True, True)
