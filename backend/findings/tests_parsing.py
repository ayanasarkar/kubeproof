"""Real-world credential shapes that used to be refused or misjudged."""
from datetime import datetime, timedelta, timezone

import jwt
import yaml

from .models import Finding
from .testutil import KEY, KubeProofTestCase, b64, eks_token, key_pem, kubeconfig, make_cert, make_token

ARN = "arn:aws:eks:ap-south-1:123456789012:cluster/prod-payments"
EKS_CLI = yaml.safe_dump({
    "apiVersion": "v1", "kind": "Config", "current-context": ARN,
    "clusters": [{"name": ARN, "cluster": {"server": "https://ABCDEF1234567890.gr7.ap-south-1.eks.amazonaws.com"}}],
    "contexts": [{"name": ARN, "context": {"cluster": ARN, "user": ARN}}],
    "users": [{"name": ARN, "user": {"exec": {
        "apiVersion": "client.authentication.k8s.io/v1beta1", "command": "aws",
        "args": ["--region", "ap-south-1", "eks", "get-token", "--cluster-name", "prod-payments",
                 "--role-arn", "arn:aws:iam::123456789012:role/deployer"]}}}],
})


def client_cert_user(group=None):
    cert = make_cert("someone", KEY, group=group)
    return {"client-certificate-data": b64(cert), "client-key-data": b64(key_pem(KEY))}


class StaticTokenTests(KubeProofTestCase):
    def test_plain_token_kubeconfig_is_accepted(self):
        data = self.analyze(kubeconfig("https://k8s.shop.example.com:6443", {"token": "s3cr3t-static-token-value"}))
        self.assertEqual((data["type"], data["signature"], data["risk"]), ("kubeconfig", "not_checked", "high"))
        self.assertIn("static token", " ".join(data["risk_reasons"]))
        self.assertIn("not signed", " ".join(data["limits"]))

    def test_bootstrap_token_is_medium(self):
        data = self.analyze(kubeconfig("https://k8s.shop.example.com:6443", {"token": "abcdef.0123456789abcdef"}))
        self.assertEqual(data["risk"], "medium")
        self.assertIn("bootstrap token", " ".join(data["risk_reasons"]))

    def test_token_and_kubeconfig_are_one_finding(self):
        token = make_token()
        first = self.analyze(token)
        again = self.analyze(kubeconfig(user={"token": token}))
        self.assertEqual((again["id"], again["times_seen"]), (first["id"], 2))
        self.assertEqual(Finding.objects.count(), 1)

    def test_same_key_in_two_layouts_is_one_finding(self):
        user = {"token": "s3cr3t-static-token-value"}
        first = self.analyze(kubeconfig(user=user))
        again = self.analyze(kubeconfig(user=user, name="other-name") + "\n# a comment\n")
        self.assertEqual(again["id"], first["id"])

    def test_login_provider_token_in_token_field(self):
        token = jwt.encode({"iss": "https://login.example.com", "sub": "alice",
                            "exp": datetime.now(timezone.utc) + timedelta(hours=1)}, KEY, algorithm="RS256")
        data = self.analyze(kubeconfig(user={"token": token}))
        self.assertEqual((data["signature"], data["risk"]), ("not_checked", "medium"))


class NoSecretTests(KubeProofTestCase):
    def test_aws_cli_kubeconfig_is_low_and_names_the_cluster(self):
        data = self.analyze(EKS_CLI)
        self.assertEqual(data["risk"], "low")
        self.assertIn("no secret", data["risk_reasons"][0])
        self.assertIn("aws command", data["risk_reasons"][0])
        self.assertEqual(data["cluster"], {"provider": "EKS", "project": "123456789012",
                                           "location": "ap-south-1", "name": "prod-payments"})
        owner = data["owners"][0]
        self.assertEqual((owner["name"], owner["confidence"]), ("AWS account 123456789012", "low"))
        self.assertIn("hints, not proof", " ".join(data["limits"]))
        self.assertNotIn("revoked", " ".join(data["limits"]))  # nothing to revoke

    def test_aws_cli_args_without_arn(self):
        config = yaml.safe_load(EKS_CLI)
        for section in ("clusters", "contexts", "users"):
            config[section][0]["name"] = "payments"
        config["contexts"][0]["context"] = {"cluster": "payments", "user": "payments"}
        config["current-context"] = "payments"
        data = self.analyze(yaml.safe_dump(config))
        self.assertEqual(data["cluster"]["name"], "prod-payments")
        self.assertEqual(data["cluster"]["location"], "ap-south-1")
        self.assertIn("AWS account 123456789012", [o["name"] for o in data["owners"]])  # from the role ARN

    def test_gcloud_kubeconfig(self):
        name = "gke_shop-prod-4411_asia-south1_web"
        config = kubeconfig("https://34.100.1.2", {"exec": {"command": "gke-gcloud-auth-plugin"}}, name=name)
        data = self.analyze(config)
        self.assertEqual(data["risk"], "low")
        self.assertEqual(data["cluster"], {"provider": "GKE", "project": "shop-prod-4411",
                                           "location": "asia-south1", "name": "web"})
        self.assertEqual(data["owners"][0]["confidence"], "low")

    def test_certificate_without_key_is_low(self):
        user = {"client-certificate-data": b64(make_cert("admin", KEY, group="system:masters")),
                "client-key": "/home/alice/.kube/admin.key"}
        data = self.analyze(kubeconfig(user=user))
        self.assertEqual(data["risk"], "low")
        self.assertIn("/home/alice/.kube/admin.key", data["risk_reasons"][0])


class LocalClusterTests(KubeProofTestCase):
    def test_kind_cluster_is_low_even_as_admin(self):
        data = self.analyze(kubeconfig("https://127.0.0.1:43215", client_cert_user("system:masters"), name="kind-kind"))
        self.assertEqual(data["risk"], "low")
        self.assertIn("kind test cluster", data["risk_reasons"][0])

    def test_minikube_and_docker_desktop(self):
        for name in ("minikube", "docker-desktop"):
            data = self.analyze(kubeconfig("https://127.0.0.1:6443", {"token": f"tok-{name}-1234567"}, name=name))
            self.assertEqual(data["risk"], "low", name)

    def test_k3s_loopback_is_not_called_harmless(self):
        data = self.analyze(kubeconfig("https://127.0.0.1:6443", client_cert_user("system:masters"), name="default"))
        self.assertEqual(data["risk"], "critical")
        self.assertIn("k3s", " ".join(data["risk_reasons"]))

    def test_other_context_does_not_make_it_local(self):
        config = yaml.safe_load(kubeconfig("https://api.shop.example.com", {"token": "s3cr3t-static-token-value"}))
        config["clusters"].append({"name": "kind-kind", "cluster": {"server": "https://127.0.0.1:1"}})
        self.assertEqual(self.analyze(yaml.safe_dump(config))["risk"], "high")


class OtherSecretTests(KubeProofTestCase):
    def test_oidc_refresh_token(self):
        user = {"auth-provider": {"name": "oidc", "config": {"refresh-token": "r3fr3sh", "idp-issuer-url": "x"}}}
        data = self.analyze(kubeconfig(user=user))
        self.assertEqual(data["risk"], "high")
        self.assertIn("refresh token", data["risk_reasons"][0])

    def test_expired_gcp_access_token(self):
        user = {"auth-provider": {"name": "gcp", "config": {"access-token": "ya29.x", "expiry": "2020-01-01T00:00:00Z"}}}
        self.assertEqual(self.analyze(kubeconfig(user=user))["status"], "expired")

    def test_password(self):
        data = self.analyze(kubeconfig(user={"username": "admin", "password": "hunter2"}))
        self.assertIn("1.19", " ".join(data["risk_reasons"]))

    def test_eks_token(self):
        live = self.analyze(eks_token(minutes_ago=2))
        self.assertEqual((live["type"], live["status"], live["risk"]), ("eks_token", "unknown", "high"))
        self.assertEqual(live["cluster"]["location"], "ap-south-1")
        dead = self.analyze(eks_token(minutes_ago=60))
        self.assertEqual((dead["status"], dead["risk"]), ("expired", "low"))

    def test_eks_token_inside_kubeconfig(self):
        data = self.analyze(EKS_CLI.replace("exec:", "token: " + eks_token(5) + "\n    old-exec:"))
        self.assertEqual(data["risk"], "high")
        self.assertEqual(data["cluster"]["name"], "prod-payments")

    def test_broken_eks_token(self):
        response = self.post(credential="k8s-aws-v1." + "A" * 40)
        self.assertEqual(response.status_code, 400)


class LimitsTests(KubeProofTestCase):
    def test_legacy_token_explains_why(self):
        token = make_token(issuer="kubernetes/serviceaccount", hours=None,
                           sub="system:serviceaccount:kube-system:ci")
        data = self.analyze(token)
        self.assertEqual(data["signature"], "not_checked")
        self.assertIn("legacy service account token", data["limits"][0])
        self.assertEqual(data["risk"], "high")

    def test_self_managed_issuer_explains_why(self):
        data = self.analyze(make_token(issuer="https://k8s.internal.example.com"))
        self.assertIn("not a GKE, EKS or AKS address", data["limits"][0])

    def test_kubeconfig_ca_not_fetched_explains_why(self):
        ca = make_cert("ca", KEY, ca=True)
        data = self.analyze(kubeconfig(user={"token": "s3cr3t-static-token-value"}, ca=ca))
        self.assertIn("allow list", " ".join(data["limits"]))

    def test_verified_token_has_receipt_and_report_shows_it(self):
        data = self.analyze(make_token())
        self.assertEqual(data["proof"]["kid"], "test")
        self.assertTrue(data["proof"]["jwks_uri"])
        text = self.client.get(f"/api/findings/{data['id']}/report/").json()["text"]
        self.assertIn("Proof receipt", text)
        self.assertIn("What we could not check", text)

    def test_unchecked_token_has_no_receipt(self):
        self.assertIsNone(self.analyze(make_token(issuer="https://k8s.internal.example.com"))["proof"])
