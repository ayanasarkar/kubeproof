"""With SSOJet sign-in on: the registry, samples, workspaces and scanner keys."""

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
        alice, bob = self.client, self.make_client()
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

    def test_each_person_gets_a_workspace_and_sees_only_its_findings(self):
        alice, bob = self.client, self.make_client()
        self.sign_in(alice, sub="user-alice", email="alice@acme.example")
        self.sign_in(bob, sub="user-bob", email="bob@other.example")
        made = alice.post("/api/analyze/", {"credential": make_token()}, content_type="application/json").json()
        self.assertEqual([f["id"] for f in alice.get("/api/findings/").json()], [made["id"]])
        self.assertEqual(bob.get("/api/findings/").json(), [])
        for url in [f"/api/findings/{made['id']}/", f"/api/findings/{made['id']}/report/"]:
            self.assertEqual(bob.get(url).status_code, 404, url)
        self.assertEqual(bob.patch(f"/api/findings/{made['id']}/", {"resolution": "rotated"},
                                   content_type="application/json").status_code, 404)
        self.assertEqual(alice.get("/api/workspace/").json()["name"], "alice@acme.example's workspace")

    def test_scanner_key_sends_findings_to_its_workspace_only(self):
        alice = self.client
        self.sign_in(alice, sub="user-alice")
        created = alice.post("/api/workspace/keys/", {"name": "ci"}, content_type="application/json")
        self.assertEqual(created.status_code, 201)
        key = created.json()["key"]
        self.assertTrue(key.startswith("kp_"))
        self.assertNotIn("key", alice.get("/api/workspace/keys/").json()[0])  # shown once, never again
        scanner = self.client_class()
        sent = scanner.post("/api/analyze/", {"credential": make_token()}, content_type="application/json",
                            HTTP_AUTHORIZATION=f"Bearer {key}")
        self.assertEqual(sent.status_code, 201, sent.content)
        self.assertEqual([f["id"] for f in alice.get("/api/findings/").json()], [sent.json()["id"]])
        # a key can send, but never read
        self.assertEqual(scanner.get("/api/findings/", HTTP_AUTHORIZATION=f"Bearer {key}").status_code, 403)
        # revoked keys stop working at once
        alice.delete(f"/api/workspace/keys/{created.json()['id']}/")
        again = scanner.post("/api/analyze/", {"credential": make_token()}, content_type="application/json",
                             HTTP_AUTHORIZATION=f"Bearer {key}")
        self.assertEqual(again.status_code, 401)

    def test_a_signed_in_browser_can_only_change_things_from_the_site(self):
        self.sign_in(self.client, sub="user-alice")
        pk = self.client.post("/api/analyze/", {"credential": make_token()}, content_type="application/json").json()["id"]
        evil = self.client.patch(f"/api/findings/{pk}/", {"resolution": "rotated"}, content_type="application/json",
                                 HTTP_ORIGIN="https://evil.example")
        self.assertEqual(evil.status_code, 403)
        self.client.defaults.pop("HTTP_ORIGIN")
        no_origin = self.client.patch(f"/api/findings/{pk}/", {"resolution": "rotated"},
                                      content_type="application/json")
        self.assertEqual(no_origin.status_code, 403)
        self.assertEqual(self.client.get(f"/api/findings/{pk}/").json()["resolution"], "open")
