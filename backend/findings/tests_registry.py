"""Owners prove control before they can register a cluster."""
from datetime import timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.utils import timezone

from .models import RegisteredCluster, RegistrationChallenge
from .testutil import ISSUER, KEY, OTHER_KEY, KubeProofTestCase, kubeconfig, make_cert, make_token

LEAF_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def signed_by(ca_key, common_name, days=1):
    now = timezone.now()
    return (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ca")]))
            .public_key(LEAF_KEY.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=days))
            .sign(ca_key, hashes.SHA256())).public_bytes(serialization.Encoding.PEM).decode()


class RegistryTests(KubeProofTestCase):
    def challenge(self):
        response = self.client.post("/api/registry/challenge/")
        self.assertEqual(response.status_code, 201)
        return response.json()

    def register(self, **body):
        body = {"owner_name": "Acme Payments", "contact": "security@acme.example", **body}
        return self.post("/api/registry/", **body)

    def test_token_proof_registers_and_then_names_the_owner(self):
        code = self.challenge()
        self.assertTrue(code["audience"].startswith("kubeproof:"))
        proof = make_token(aud=[code["audience"]], hours=0.2)
        response = self.register(method="token", nonce=code["nonce"], proof=proof)
        self.assertEqual(response.status_code, 201, response.content)
        self.assertEqual(response.json()["issuer"], ISSUER)

        leaked = self.analyze(make_token(sub="system:serviceaccount:prod:deployer"))
        owner = leaked["owners"][0]
        self.assertEqual((owner["name"], owner["confidence"], owner["contact"]),
                         ("Acme Payments", "high", "security@acme.example"))
        text = self.client.get(f"/api/findings/{leaked['id']}/report/").json()["text"]
        self.assertIn("Contact: security@acme.example", text)

    def test_code_works_once(self):
        code = self.challenge()
        proof = make_token(aud=[code["audience"]])
        self.assertEqual(self.register(method="token", nonce=code["nonce"], proof=proof).status_code, 201)
        again = self.register(method="token", nonce=code["nonce"], proof=proof)
        self.assertEqual(again.status_code, 400)
        self.assertIn("already used", again.json()["error"])

    def test_old_code_is_refused(self):
        code = self.challenge()
        RegistrationChallenge.objects.update(created_at=timezone.now() - timedelta(hours=2))
        response = self.register(method="token", nonce=code["nonce"], proof=make_token(aud=[code["audience"]]))
        self.assertEqual(response.status_code, 400)

    def test_bad_token_proofs_are_refused(self):
        code = self.challenge()
        cases = {
            "not made for this code": make_token(aud=["kubeproof:someone-else"]),
            "signature": make_token(OTHER_KEY, aud=[code["audience"]]),
            "expired": make_token(aud=[code["audience"]], hours=-1),
            "no public issuer": make_token(issuer="kubernetes/serviceaccount", aud=[code["audience"]]),
            "Only GKE, EKS and AKS": make_token(issuer="https://evil.example", aud=[code["audience"]]),
        }
        for words, proof in cases.items():
            response = self.register(method="token", nonce=code["nonce"], proof=proof)
            self.assertEqual(response.status_code, 400, words)
            self.assertIn(words, response.json()["error"])
        self.assertEqual(RegisteredCluster.objects.count(), 0)

    def test_certificate_proof(self):
        ca = make_cert("ca", KEY, ca=True).decode()
        code = self.challenge()
        response = self.register(method="certificate", nonce=code["nonce"], ca_certificate=ca,
                                 proof=signed_by(KEY, code["audience"]))
        self.assertEqual(response.status_code, 201, response.content)
        leaked = self.analyze(kubeconfig(user={"token": "s3cr3t-static-token-value"}, ca=ca.encode()))
        self.assertEqual((leaked["owners"][0]["name"], leaked["owners"][0]["confidence"]), ("Acme Payments", "medium"))

    def test_bad_certificate_proofs_are_refused(self):
        ca = make_cert("ca", KEY, ca=True).decode()
        not_ca = make_cert("ca", KEY).decode()
        code = self.challenge()
        cases = {
            "not signed by this CA": (ca, signed_by(OTHER_KEY, code["audience"])),
            "common name must be exactly": (ca, signed_by(KEY, "kubeproof:wrong")),
            "not a CA certificate": (not_ca, signed_by(KEY, code["audience"])),
            "not a PEM certificate": (ca, "hello"),
        }
        for words, (ca_text, proof) in cases.items():
            response = self.register(method="certificate", nonce=code["nonce"], ca_certificate=ca_text, proof=proof)
            self.assertEqual(response.status_code, 400, words)
            self.assertIn(words, response.json()["error"])

    def test_contact_and_name_are_required(self):
        code = self.challenge()
        proof = make_token(aud=[code["audience"]])
        self.assertEqual(self.register(method="token", nonce=code["nonce"], proof=proof,
                                       contact="call me").status_code, 400)
        self.assertEqual(self.register(method="token", nonce=code["nonce"], proof=proof,
                                       owner_name="").status_code, 400)

    def test_forged_token_does_not_get_the_registered_owner(self):
        code = self.challenge()
        self.register(method="token", nonce=code["nonce"], proof=make_token(aud=[code["audience"]]))
        forged = self.analyze(make_token(OTHER_KEY))
        self.assertNotIn("Acme Payments", [o["name"] for o in forged["owners"]])

    def test_list_and_delete(self):
        code = self.challenge()
        entry = self.register(method="token", nonce=code["nonce"], proof=make_token(aud=[code["audience"]])).json()
        self.assertEqual([e["id"] for e in self.client.get("/api/registry/").json()], [entry["id"]])
        self.assertEqual(self.client.delete(f"/api/registry/{entry['id']}/").status_code, 204)
        self.assertEqual(self.client.get("/api/registry/").json(), [])
