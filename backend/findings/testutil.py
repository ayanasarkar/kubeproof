"""Helpers for tests: invented keys, tokens, certificates and kubeconfigs."""
import base64
import json
import tempfile
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, quote, urlsplit

import jwt
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from django.conf import settings
from django.core.cache import cache
from django.test import TestCase, override_settings

ISSUER = "https://container.googleapis.com/v1/projects/demo-test/locations/asia-south1/clusters/staging-1"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# A pretend SSOJet for sign-in tests: no network and no real account.
SSO_DOMAIN = "fake.auth.ssojet.com"
SSO_ISSUER = f"https://{SSO_DOMAIN}/"
SSO_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SSO_CONF = {"DOMAIN": SSO_DOMAIN, "CLIENT_ID": "test-client", "CLIENT_SECRET": "test-only",
            "SESSION_SECRETS": ["0123456789abcdefghijklmnopqrstuvwxyz"],
            "APP_BASE_URL": "http://localhost:5173"}


def b64(data):
    return base64.b64encode(data if isinstance(data, bytes) else data.encode()).decode()


def make_token(key=KEY, issuer=ISSUER, hours=1, kid="test", sub="system:serviceaccount:default:demo", **claims):
    body = {"iss": issuer, "sub": sub, **claims}
    if hours is not None:
        body["exp"] = datetime.now(timezone.utc) + timedelta(hours=hours)
    return jwt.encode(body, key, algorithm="RS256", headers={"kid": kid} if kid else None)


def make_cert(name, key, issuer_name=None, issuer_key=None, dns=None, group=None, ca=False, days=1):
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, name)]
    if group:
        attributes.insert(0, x509.NameAttribute(NameOID.ORGANIZATION_NAME, group))
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name or name)])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(x509.Name(attributes)).issuer_name(issuer)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=days)))
    if dns:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
    if ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return builder.sign(issuer_key or key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())


def kubeconfig(server="https://api.example.com:6443", user=None, name="prod", ca=None, cluster_name=None):
    cluster = {"server": server}
    if ca:
        cluster["certificate-authority-data"] = b64(ca)
    return yaml.safe_dump({
        "apiVersion": "v1", "kind": "Config", "current-context": name,
        "clusters": [{"name": cluster_name or name, "cluster": cluster}],
        "contexts": [{"name": name, "context": {"cluster": cluster_name or name, "user": name}}],
        "users": [{"name": name, "user": user or {}}],
    })


def eks_token(minutes_ago=0, region="ap-south-1"):
    signed = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    url = (f"https://sts.{region}.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15"
           "&X-Amz-Algorithm=AWS4-HMAC-SHA256"
           f"&X-Amz-Credential={quote('AKIAIOSFODNN7EXAMPLE/20261220/' + region + '/sts/aws4_request', safe='')}"
           f"&X-Amz-Date={signed:%Y%m%dT%H%M%SZ}&X-Amz-Expires=60&X-Amz-SignedHeaders=host%3Bx-k8s-aws-id"
           "&X-Amz-Signature=" + "0" * 64)
    return "k8s-aws-v1." + base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


class KubeProofTestCase(TestCase):
    """Uses a local key file for ISSUER, so no test touches the network.

    Sign-in is off unless a test class sets uses_ssojet = True, whatever your own
    backend/.env says. With it on, sign_in() logs in through a pretend SSOJet.
    """

    uses_ssojet = False

    def setUp(self):
        cache.clear()
        self._block_network()
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump({"keys": [{**jwk, "kid": "test"}]}, handle)
        handle.close()
        middleware = [m for m in settings.MIDDLEWARE if "ssojet" not in m]
        overrides = {"LOCAL_JWKS_FILE": handle.name, "LOCAL_JWKS_ISSUER": ISSUER, "ALLOWED_TEST_HOSTS": []}
        if self.uses_ssojet:
            overrides.update(SSOJET=SSO_CONF, ROOT_URLCONF="findings.test_urls",
                             MIDDLEWARE=middleware + ["ssojet.django.middleware.SSOJetMiddleware"])
        else:
            overrides.update(SSOJET=None, MIDDLEWARE=middleware)
        overrides.update(DEAD_CONFIRM_SECONDS=0, OWNER_DEAD_CONFIRM_SECONDS=0, AGENT_RECHECK_SECONDS=300)
        override = override_settings(**overrides)
        override.enable()
        self.addCleanup(override.disable)
        if self.uses_ssojet:
            self.client = self.make_client()
            self._start_fake_ssojet()

    def _block_network(self):
        """No test may reach the internet: a real provider, SSOJet or n8n call fails the test."""
        import socket
        from unittest.mock import patch

        real_connect, attempts = socket.socket.connect, []

        def connect(sock, address, *rest):
            host = address[0] if isinstance(address, tuple) else address
            if isinstance(host, str) and (host.startswith("127.") or host in ("::1", "localhost")):
                return real_connect(sock, address, *rest)
            attempts.append(host)  # code under test may swallow the error, so it is also checked at the end
            raise OSError(f"A test tried to connect to {host}. Mock it.")

        def check():
            if attempts:
                self.fail(f"The test tried to reach the network: {attempts}")

        import requests.adapters
        from urllib.parse import urlsplit

        real_send = requests.adapters.HTTPAdapter.send

        def send(adapter, request, *args, **kwargs):  # catches calls made through an HTTP proxy too
            host = urlsplit(request.url).hostname or ""
            if host.startswith("127.") or host in ("::1", "localhost"):
                return real_send(adapter, request, *args, **kwargs)
            attempts.append(host)
            raise requests.ConnectionError(f"A test tried to connect to {host}. Mock it.")

        self.addCleanup(check)
        for blocker in (patch.object(socket.socket, "connect", connect),
                        patch.object(requests.adapters.HTTPAdapter, "send", send)):
            blocker.start()
            self.addCleanup(blocker.stop)

    def make_client(self):
        """A browser on the site itself: it sends the site's address as its Origin."""
        from django.test import Client
        return Client(HTTP_ORIGIN="http://testserver")

    def _start_fake_ssojet(self):
        import httpx
        from ssojet import SSOJetClient
        from ssojet.django import helpers, reset_client

        reset_client()
        self.addCleanup(reset_client)
        self.signing_key, self.nonce = SSO_KEY, ""
        self.user_sub, self.user_email = "user-1", "dev@example.com"
        http = httpx.Client(transport=httpx.MockTransport(self.provider))
        helpers._client = SSOJetClient(
            domain=SSO_DOMAIN, client_id="test-client", client_secret="test-only",
            app_base_url=SSO_CONF["APP_BASE_URL"], session_secrets=SSO_CONF["SESSION_SECRETS"], http_client=http)

    def provider(self, request):
        import httpx

        path = request.url.path
        if path.endswith("openid-configuration"):
            return httpx.Response(200, json={
                "issuer": SSO_ISSUER, "authorization_endpoint": SSO_ISSUER + "authorize",
                "token_endpoint": SSO_ISSUER + "token", "jwks_uri": SSO_ISSUER + "jwks"})
        if path.endswith("jwks"):
            jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(SSO_KEY.public_key()))
            return httpx.Response(200, json={"keys": [{**jwk, "kid": "k1"}]})
        claims = {"iss": SSO_ISSUER, "aud": "test-client", "sub": self.user_sub, "email": self.user_email,
                  "nonce": self.nonce, "iat": int(time.time()), "exp": int(time.time()) + 300}
        token = jwt.encode(claims, self.signing_key, algorithm="RS256", headers={"kid": "k1"})
        return httpx.Response(200, json={"access_token": "opaque", "id_token": token, "expires_in": 300})

    def sign_in(self, client=None, sub=None, email=None):
        """Log in through the pretend SSOJet, as sub if given. Returns the callback response."""
        client = client or self.client
        self.user_sub, self.user_email = sub or self.user_sub, email or self.user_email
        start = client.get("/auth/login?returnTo=/findings")
        query = parse_qs(urlsplit(start["Location"]).query)
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(query["redirect_uri"], ["http://localhost:5173/auth/callback"])
        self.nonce = query["nonce"][0]
        return client.get("/auth/callback", {"code": "abc", "state": query["state"][0]})

    def post(self, url="/api/analyze/", **body):
        return self.client.post(url, body, content_type="application/json")

    def analyze(self, credential, **body):
        response = self.post(credential=credential, **body)
        self.assertEqual(response.status_code, 201, response.content)
        return response.json()
