"""With SSOJet sign-in on: the registry, samples and the team's shared findings."""
from django.test import Client

from .testutil import KubeProofTestCase, make_token


class RegistrySignInTests(KubeProofTestCase):
    uses_ssojet = True

    def register(self, client, code):
        body = {"owner_name": "Acme", "contact": "sec@acme.example", "method": "token",
                "nonce": code["nonce"], "proof": make_token(aud=[code["audience"]])}
        return client.post("/api/registry/", body, content_type="application/json")

    def test_registry_needs_sign_in(self):
        for method, url in [("post", "/api/registry/challenge/"), ("get", "/api/registry/"),
                            ("post", "/api/registry/"), ("delete", "/api/registry/1/")]:
            response = getattr(self.client, method)(url, content_type="application/json")
            self.assertEqual(response.status_code, 401, url)
            self.assertEqual(response.json(), {"error": "Sign in first."})

    def test_samples_stay_public(self):
        response = self.client.get("/api/samples/")
        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(len(response.json()), 6)

    def test_a_code_belongs_to_the_user_who_asked_for_it(self):
        alice, bob = self.client, Client()
        self.sign_in(alice, sub="user-alice", email="alice@acme.example")
        self.sign_in(bob, sub="user-bob", email="bob@acme.example")
        code = alice.post("/api/registry/challenge/").json()

        stolen = self.register(bob, code)
        self.assertEqual(stolen.status_code, 400)
        self.assertIn("already used", stolen.json()["error"])

        entry = self.register(alice, code)
        self.assertEqual(entry.status_code, 201, entry.content)
        entry = entry.json()
        self.assertEqual([e["id"] for e in alice.get("/api/registry/").json()], [entry["id"]])
        self.assertEqual(bob.get("/api/registry/").json(), [])
        self.assertEqual(bob.delete(f"/api/registry/{entry['id']}/").status_code, 404)

        # Everyone benefits: a leak from Alice's cluster names her owner, whoever finds it.
        leaked = self.analyze(make_token(sub="system:serviceaccount:prod:deployer"))
        self.assertEqual(leaked["owners"][0]["name"], "Acme")

    def test_findings_are_shared_by_the_team(self):
        made = self.analyze(make_token())  # the scanner, not signed in
        alice, bob = self.client, Client()
        self.sign_in(alice, sub="user-alice")
        self.sign_in(bob, sub="user-bob")
        for client in (alice, bob):
            self.assertEqual([f["id"] for f in client.get("/api/findings/").json()], [made["id"]])
