"""The kill loop: liveness verdicts, public re-checks, the ledger and death certificates.

The promise tested hardest here: KubeProof never calls a live credential dead.
"""
import base64
import hashlib
import json
from datetime import timedelta
from unittest.mock import patch

import jwt
from django.core.management import call_command
from django.test import override_settings
from django.utils import timezone

from . import ledger, liveness, signing
from .models import DeathCertificate, Finding, FindingEvent, LedgerEntry, RegisteredCluster
from .testutil import KEY, OTHER_KEY, ISSUER, KubeProofTestCase, b64, kubeconfig, make_cert, make_token

POD = {"kubernetes.io": {"namespace": "prod", "pod": {"name": "api-7d9f", "uid": "pod-uid-1"},
                         "serviceaccount": {"name": "deployer", "uid": "sa-uid-1"}}}


def bound_token(**extra):
    return make_token(sub="system:serviceaccount:prod:deployer", **{**POD, **extra})


class LifecycleTests(KubeProofTestCase):
    def write_keys(self, *kids):
        """Replace the test issuer's public key list."""
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
        from django.conf import settings
        with open(settings.LOCAL_JWKS_FILE, "w") as handle:
            json.dump({"keys": [{**jwk, "kid": kid} for kid in kids]}, handle)

    def recheck(self, pk):
        response = self.client.post(f"/api/findings/{pk}/recheck/")
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()

    def test_binding_claims_are_kept_and_the_secret_never_is(self):
        token = bound_token()
        data = self.analyze(token)
        self.assertEqual(data["claims"]["pod"], {"name": "api-7d9f", "uid": "pod-uid-1"})
        self.assertEqual(data["claims"]["serviceaccount"]["uid"], "sa-uid-1")
        self.assertEqual(data["liveness"], "possibly_live")
        self.assertEqual(data["agent_check"], "bound_pod")
        everything = json.dumps([list(Finding.objects.values()), list(FindingEvent.objects.values()),
                                 list(LedgerEntry.objects.values())], default=str)
        for part in token.split("."):
            self.assertNotIn(part, everything)

    def test_first_verdicts(self):
        self.assertEqual(self.analyze(make_token(hours=-1))["liveness"], "dead")
        self.assertEqual(self.analyze(make_token(OTHER_KEY))["liveness"], "invalid")
        legacy = make_token(issuer="kubernetes/serviceaccount", hours=None)
        self.assertEqual(self.analyze(legacy)["liveness"], "unknown")
        cli = kubeconfig(user={"exec": {"command": "aws", "args": ["eks", "get-token"]}})
        self.assertEqual(self.analyze(cli)["liveness"], "no_secret")
        dead = Finding.objects.get(liveness="dead")
        self.assertEqual(dead.liveness_source, "time")
        self.assertFalse(DeathCertificate.objects.exists())  # dead before it was found: nothing was killed

    def test_static_tokens_get_a_keyed_fingerprint(self):
        config = kubeconfig(user={"token": "hunter2"})
        data = self.analyze(config)
        self.assertEqual(data["fingerprint_kind"], "keyed")
        self.assertNotEqual(data["fingerprint"], hashlib.sha256(b"hunter2").hexdigest())
        self.assertEqual(self.analyze(config)["id"], data["id"])  # still one finding per secret
        text = self.client.get(f"/api/findings/{data['id']}/report/").json()["text"]
        self.assertIn("Fingerprint (keyed)", text)

    def test_a_removed_key_must_be_seen_twice_then_it_is_dead_with_a_certificate(self):
        pk = self.analyze(bound_token())["id"]
        self.write_keys("newer-key")
        first = self.recheck(pk)
        self.assertEqual(first["liveness"], "possibly_live")  # one sighting is not proof
        self.assertIn("no longer publishes", first["pending"])
        second = self.recheck(pk)
        self.assertEqual((second["liveness"], second["liveness_source"]), ("dead", "public"))
        self.assertIn("key ID test", second["liveness_reasons"][0])
        self.assertIsNotNone(second["time_to_dead_seconds"])
        self.assertEqual(second["events"][-1]["liveness_to"], "dead")

        certificate = self.client.get(f"/api/certificates/{second['certificate']['public_id']}/").json()
        public = signing.public_key_from_b64(certificate["server_key"]["public_key"])
        statement = signing.open_envelope(certificate["envelope"], public, signing.CERTIFICATE_TYPE)
        self.assertEqual(statement["subject"]["fingerprint"], second["fingerprint"])
        self.assertEqual((statement["verdict"], statement["proven_by"]), ("dead", "public"))
        self.assertEqual(statement["evidence"]["signal"], "key_removed")
        self.assertFalse(statement["logged_in_with_the_credential"])
        self.assertTrue(self.client.get("/api/ledger/verify/").json()["ok"])

    @override_settings(DEAD_CONFIRM_SECONDS=600)
    def test_two_quick_sightings_are_not_enough(self):
        pk = self.analyze(bound_token())["id"]
        self.write_keys("newer-key")
        self.recheck(pk)
        self.assertEqual(self.recheck(pk)["liveness"], "possibly_live")

    def test_a_provider_having_a_bad_day_never_kills_a_finding(self):
        from .verify import HttpStatus
        pk = self.analyze(bound_token())["id"]
        for error in [ConnectionError("timeout"), HttpStatus(503), HttpStatus(500), ValueError("garbage")]:
            with patch("findings.liveness.verify.current_kids", side_effect=error):
                data = self.recheck(pk)
                data = self.recheck(pk)
            self.assertEqual(data["liveness"], "possibly_live", error)
        self.assertIn("nothing was concluded", Finding.objects.get(pk=pk).liveness_evidence["last_error"])

    def test_a_deleted_cluster_is_dead_after_two_checks(self):
        from .verify import HttpStatus
        pk = self.analyze(bound_token())["id"]
        with patch("findings.liveness.verify.current_kids", side_effect=HttpStatus(404)):
            self.recheck(pk)
            data = self.recheck(pk)
        self.assertEqual(data["liveness"], "dead")
        self.assertIn("cluster was deleted", data["liveness_reasons"][0])

    def test_a_key_that_comes_back_resets_the_count(self):
        pk = self.analyze(bound_token())["id"]
        self.write_keys("newer-key")
        self.recheck(pk)
        self.write_keys("test", "newer-key")
        self.assertIsNone(self.recheck(pk)["pending"])
        self.write_keys("newer-key")
        self.assertEqual(self.recheck(pk)["liveness"], "possibly_live")  # counting starts again

    def test_expiry_found_on_a_recheck(self):
        pk = self.analyze(bound_token())["id"]
        Finding.objects.filter(pk=pk).update(expires_at=timezone.now() - timedelta(minutes=1))
        data = self.recheck(pk)
        self.assertEqual((data["liveness"], data["liveness_source"]), ("dead", "time"))

    def test_seeing_it_again_does_not_undo_a_proven_death(self):
        token = bound_token()
        pk = self.analyze(token)["id"]
        self.write_keys("newer-key")
        self.recheck(pk)
        self.recheck(pk)
        self.write_keys("newer-key")
        again = self.analyze(token)  # the signature can't be checked now; the verdict must hold
        self.assertEqual((again["id"], again["liveness"]), (pk, "dead"))

    def test_the_ledger_shows_tampering(self):
        pk = self.analyze(bound_token())["id"]
        self.recheck(pk)
        self.assertTrue(self.client.get("/api/ledger/verify/").json()["ok"])
        first = LedgerEntry.objects.order_by("seq").first()
        LedgerEntry.objects.filter(pk=first.pk).update(body={**first.body, "liveness": "dead"})
        result = self.client.get("/api/ledger/verify/").json()
        self.assertEqual((result["ok"], result["broken_at"]), (False, 1))

    def test_a_changed_certificate_fails_verification(self):
        pk = self.analyze(bound_token())["id"]
        self.write_keys("newer-key")
        self.recheck(pk)
        data = self.recheck(pk)
        envelope = self.client.get(f"/api/certificates/{data['certificate']['public_id']}/").json()["envelope"]
        statement = json.loads(base64.b64decode(envelope["payload"]))
        statement["verdict"] = "alive"
        forged = {**envelope, "payload": b64(signing.canonical(statement))}
        public = signing.public_key_from_b64(signing.server_public()["public_key"])
        with self.assertRaises(signing.SignatureError):
            signing.open_envelope(forged, public, signing.CERTIFICATE_TYPE)

    def test_metrics_count_alive_and_time_to_dead(self):
        pk = self.analyze(bound_token())["id"]
        self.analyze(make_token(sub="system:serviceaccount:prod:other", hours=2))
        self.write_keys("newer-key")
        self.recheck(pk)
        self.recheck(pk)
        numbers = self.client.get("/api/metrics/").json()
        self.assertEqual(numbers["by_liveness"]["dead"], 1)
        self.assertEqual(numbers["killed"], 1)
        self.assertIsNotNone(numbers["median_time_to_dead_seconds"])

    def test_the_recheck_command_runs_the_same_checks(self):
        pk = self.analyze(bound_token())["id"]
        self.write_keys("newer-key")
        from .management.commands.recheck import recheck_all
        recheck_all()
        recheck_all()
        self.assertEqual(Finding.objects.get(pk=pk).liveness, "dead")
        call_command("recheck", stdout=__import__("io").StringIO())

    def test_report_says_whether_it_lives_and_how_to_kill_it(self):
        data = self.analyze(bound_token())
        text = self.client.get(f"/api/findings/{data['id']}/report/").json()["text"]
        self.assertIn("Is it still alive? POSSIBLY LIVE", text)
        self.assertIn("Delete the pod prod/api-7d9f", text)
        self.assertIn("rotate the cluster's service account signing key", text)
        steps = self.client.get(f"/api/findings/{data['id']}/").json()["kill_plan"]
        self.assertEqual(steps[0]["confirm"], "agent")

    def test_admin_certificate_kill_plan_is_honest(self):
        admin = {"client-certificate-data": b64(make_cert("admin", KEY, group="system:masters")),
                 "client-key-data": b64(b"not-a-real-key")}
        data = self.analyze(kubeconfig(user=admin))
        steps = " ".join(s["do"] for s in data["kill_plan"])
        self.assertIn("cannot revoke a client certificate", steps)
        self.assertIn("Replace the cluster's CA", steps)


class OwnerContactTests(KubeProofTestCase):
    """A made-up token must not be enough to learn who owns a registered cluster."""

    def register(self):
        code = self.client.post("/api/registry/challenge/").json()
        body = {"owner_name": "Acme", "contact": "sec@acme.example", "method": "token", "nonce": code["nonce"],
                "proof": make_token(aud=[code["audience"]])}
        self.assertEqual(self.post("/api/registry/", **body).status_code, 201)

    def test_contact_only_with_a_verified_signature(self):
        self.register()
        made_up = make_token(OTHER_KEY, kid="some-other-key")  # right issuer, unknown key
        owner = self.analyze(made_up)["owners"][0]
        self.assertEqual((owner["name"], owner["confidence"]), ("Acme", "medium"))
        self.assertNotIn("contact", owner)
        self.assertIn("send it to them through KubeProof", " ".join(owner["evidence"]))
        real = self.analyze(make_token())["owners"][0]
        self.assertEqual(real["contact"], "sec@acme.example")

    def test_contact_for_a_copied_ca_is_hidden_but_a_signed_client_cert_shows_it(self):
        ca = make_cert("ca", KEY, ca=True)
        RegisteredCluster.objects.create(workspace=self.workspace(), owner_name="Acme", contact="sec@acme.example",
                                         method="certificate", ca_fingerprint=self.ca_fingerprint(ca))
        copied = self.analyze(kubeconfig(user={"token": "s3cr3t-static-token-value"}, ca=ca))
        self.assertNotIn("contact", copied["owners"][0])
        signed = make_cert("dev", OTHER_KEY, issuer_name="ca", issuer_key=KEY)
        user = {"client-certificate-data": b64(signed), "client-key-data": b64(b"key")}
        proven = self.analyze(kubeconfig(user=user, ca=ca))
        self.assertEqual(proven["owners"][0]["contact"], "sec@acme.example")
        self.assertTrue(proven["claims"]["cert_signed_by_ca"])

    def workspace(self):
        from .auth import local_workspace
        return local_workspace()

    def ca_fingerprint(self, pem):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        return hashlib.sha256(x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)).hexdigest()


class HeaderTests(KubeProofTestCase):
    def test_api_responses_cannot_run_or_be_framed(self):
        response = self.client.get("/api/health/")
        self.assertIn("default-src 'none'", response["Content-Security-Policy"])
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertEqual(response["Referrer-Policy"], "same-origin")
        self.assertEqual(response["X-Content-Type-Options"], "nosniff")

    def test_public_keys_are_published(self):
        keys = self.client.get("/api/keys/").json()["keys"]
        self.assertEqual(keys[0]["algorithm"], "ed25519")
        self.assertEqual(len(base64.b64decode(keys[0]["public_key"])), 32)

    def test_unknown_certificate_is_404(self):
        self.assertEqual(self.client.get("/api/certificates/nope/").status_code, 404)

    def test_ledger_survives_a_restart_of_counting(self):
        workspace = __import__("findings.auth", fromlist=["x"]).local_workspace()
        for n in range(5):
            ledger.append(workspace, "test", {"n": n})
        self.assertEqual(ledger.verify(workspace)["length"], 5)
        self.assertEqual(liveness.merge(("dead", "public", []), ("possibly_live", "public", [])), ("dead", "public", []))
        self.assertEqual(liveness.merge(("live", "owner", []), ("possibly_live", "public", [])), ("live", "owner", []))
        self.assertEqual(liveness.merge(("live", "owner", []), ("dead", "time", [])), ("dead", "time", []))
        self.assertEqual(ISSUER, ISSUER)
