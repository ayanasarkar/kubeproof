import base64
import json
from unittest.mock import patch

import yaml

from .models import Finding
from .scoring import owner_domain
from .testutil import KEY, OTHER_KEY, KubeProofTestCase, key_pem, make_cert, make_token


class AnalyzeTests(KubeProofTestCase):
    def post(self, **body):
        return self.client.post("/api/analyze/", body, content_type="application/json")

    def test_valid_token_is_verified_and_not_stored(self):
        token = make_token()
        response = self.post(credential=token)
        self.assertEqual(response.status_code, 201)
        data = response.json()
        self.assertEqual((data["signature"], data["status"]), ("verified", "possibly_live"))
        self.assertEqual(data["cluster"]["name"], "staging-1")
        stored = json.dumps(list(Finding.objects.values()), default=str)
        for part in token.split("."):
            self.assertNotIn(part, stored + response.content.decode())

    def test_wrong_key_fails(self):
        data = self.post(credential=make_token(OTHER_KEY)).json()
        self.assertEqual((data["signature"], data["status"]), ("failed", "unknown"))

    def test_expired(self):
        self.assertEqual(self.post(credential=make_token(hours=-1)).json()["status"], "expired")

    def test_unknown_issuer_is_never_contacted(self):
        for issuer in ["http://169.254.169.254/", "https://evil.example/x",
                       "https://container.googleapis.com.evil.example/v1"]:
            with patch("findings.verify.requests.get") as get:
                data = self.post(credential=make_token(issuer=issuer)).json()
                get.assert_not_called()
            self.assertEqual(data["signature"], "not_checked")

    def test_kubeconfig_ca_match_with_sample(self):
        ca = make_cert("ca", KEY)
        leaf = make_cert("apiserver", OTHER_KEY, "ca", KEY, dns="api.example.co.in")
        config = yaml.safe_dump({"clusters": [{"name": "c", "cluster": {
            "server": "https://user:pw@api.example.co.in:6443",
            "certificate-authority-data": base64.b64encode(ca).decode()}}], "users": []})
        data = self.post(credential=config, server_cert=leaf.decode()).json()
        self.assertEqual(data["ca_match"], "matched")
        self.assertEqual(data["server"], "https://api.example.co.in:6443")
        self.assertEqual(data["owners"][0]["name"], "example.co.in")
        self.assertEqual(data["status"], "unknown")  # a sample does not prove it is live
        wrong = make_cert("apiserver", OTHER_KEY, "ca", OTHER_KEY)
        self.assertEqual(self.post(credential=config, server_cert=wrong.decode()).json()["ca_match"], "no_match")

    def test_bad_input(self):
        for body in [{}, {"credential": ""}, {"credential": "hello"}, {"credential": 5},
                     {"credential": "a.b.c"}, {"credential": "x" * 70000},
                     {"credential": "clusters: [{cluster: {certificate-authority-data: '!!'}}]"}]:
            response = self.post(**body)
            self.assertEqual(response.status_code, 400, body.keys())
            self.assertIn("error", response.json())

    def test_owner_domain(self):
        self.assertEqual(owner_domain("*.api.shop.com"), "shop.com")
        self.assertIsNone(owner_domain("kubernetes.default.svc"))
        self.assertIsNone(owner_domain("10.0.0.1"))
        self.assertIsNone(owner_domain("kubernetes.default"))

    def test_list_detail_and_report(self):
        token = make_token()
        pk = self.post(credential=token).json()["id"]
        self.assertEqual([f["id"] for f in self.client.get("/api/findings/").json()], [pk])
        response = self.client.get(f"/api/findings/{pk}/")
        self.assertEqual(response.json()["identity"]["namespace"], "default")
        self.assertEqual(response["Cache-Control"], "no-store")
        text = self.client.get(f"/api/findings/{pk}/report/").json()["text"]
        self.assertIn("staging-1", text)
        self.assertIn("default/demo", text)
        for part in token.split("."):
            self.assertNotIn(part, text)

    def test_missing_finding_is_json(self):
        for url in ["/api/findings/999/", "/api/findings/999/report/"]:
            response = self.client.get(url)
            self.assertEqual(response.status_code, 404)
            self.assertIn("error", response.json())

    def test_same_credential_is_one_finding(self):
        token = make_token()
        first = self.post(credential=token).json()
        self.client.patch(f"/api/findings/{first['id']}/", {"resolution": "reported"},
                          content_type="application/json")
        again = self.post(credential=token).json()
        self.assertEqual((again["id"], again["times_seen"], again["resolution"]), (first["id"], 2, "reported"))
        self.assertEqual(Finding.objects.count(), 1)

    def test_bad_resolution(self):
        pk = self.post(credential=make_token()).json()["id"]
        for body in [{}, {"resolution": "deleted"}]:
            response = self.client.patch(f"/api/findings/{pk}/", body, content_type="application/json")
            self.assertEqual(response.status_code, 400)

    def test_admin_certificate_is_critical(self):
        cert = make_cert("kubernetes-admin", KEY, group="system:masters")
        config = yaml.safe_dump({"clusters": [{"name": "c", "cluster": {"server": "https://10.0.0.1:6443"}}],
                                 "users": [{"name": "u", "user": {
                                     "client-certificate-data": base64.b64encode(cert).decode(),
                                     "client-key-data": base64.b64encode(key_pem(KEY)).decode()}}]})
        data = self.post(credential=config).json()
        self.assertEqual(data["risk"], "critical")
        self.assertEqual(data["identity"]["groups"], ["system:masters"])

    def test_risk_levels(self):
        self.assertEqual(self.post(credential=make_token()).json()["risk"], "high")
        self.assertEqual(self.post(credential=make_token(hours=-1)).json()["risk"], "low")
        self.assertEqual(self.post(credential=make_token(OTHER_KEY)).json()["risk"], "low")

    def test_rotated_key_is_not_called_forged(self):
        data = self.post(credential=make_token(kid="older-key")).json()
        self.assertEqual(data["signature"], "not_checked")

    def test_yaml_aliases_are_refused(self):
        bomb = "a: &a [x,x]\nb: &b [*a,*a]\nclusters:\n- cluster:\n    server: *b\n"
        response = self.post(credential=bomb)
        self.assertEqual(response.status_code, 400)
        self.assertIn("aliases", response.json()["error"])
        nested = "clusters:\n- name: c\n  cluster:\n    server: [x]\n"
        self.assertEqual(self.post(credential=nested).status_code, 400)

    def test_certificate_name_cannot_add_report_lines(self):
        self.assertIsNone(owner_domain("x.com\nrisk: none.com"))
