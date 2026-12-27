"""Sign-in, tested against a pretend SSOJet. No network and no real account."""
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from .testutil import KubeProofTestCase


class SignInTests(KubeProofTestCase):
    uses_ssojet = True

    def test_reading_needs_sign_in_but_the_scanner_does_not(self):
        token = jwt.encode({"sub": "system:serviceaccount:default:demo"}, "x" * 40, algorithm="HS256")
        made = self.client.post("/api/analyze/", {"credential": token}, content_type="application/json")
        self.assertEqual(made.status_code, 201)
        pk = made.json()["id"]
        for url in ["/api/findings/", f"/api/findings/{pk}/", f"/api/findings/{pk}/report/"]:
            response = self.client.get(url)
            self.assertEqual(response.status_code, 401, url)
            self.assertIn("error", response.json())
        patch = self.client.patch(f"/api/findings/{pk}/", {"resolution": "rotated"},
                                  content_type="application/json")
        self.assertEqual(patch.status_code, 401)

    def test_sign_in_then_read_then_sign_out(self):
        callback = self.sign_in()
        self.assertEqual((callback.status_code, callback["Location"]), (302, "/findings"))
        self.assertEqual(self.client.get("/auth/session").json(),
                         {"enabled": True, "user": "dev@example.com"})
        self.assertEqual(self.client.get("/api/findings/").status_code, 200)
        self.assertEqual(self.client.post("/auth/logout", HTTP_ORIGIN="https://evil.example").status_code, 403)
        self.client.post("/auth/logout", HTTP_ORIGIN="http://localhost:5173")
        self.assertEqual(self.client.get("/api/findings/").status_code, 401)

    def test_token_signed_by_someone_else_is_refused(self):
        self.signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.assertEqual(self.sign_in().status_code, 400)
        self.assertEqual(self.client.get("/api/findings/").status_code, 401)

    def test_made_up_cookie_is_refused(self):
        self.client.cookies["__ssojet_session"] = "made-up"
        self.assertEqual(self.client.get("/api/findings/").status_code, 401)
