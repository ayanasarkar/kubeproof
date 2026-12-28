"""Sources, alerts, samples and the production settings."""
import json
from unittest.mock import patch

from django.test import override_settings

from . import samples
from .models import Finding
from .testutil import KubeProofTestCase, kubeconfig, make_cert, make_token, KEY, key_pem, b64

ADMIN = {"client-certificate-data": b64(make_cert("admin", KEY, group="system:masters")),
         "client-key-data": b64(key_pem(KEY))}


class SourceTests(KubeProofTestCase):
    def test_sources_are_kept_once_each_and_reported(self):
        token = make_token()
        self.analyze(token, source="github.com/acme/app@1a2b/deploy/ci.env:4")
        self.analyze(token, source="github.com/acme/app@1a2b/deploy/ci.env:4")
        data = self.analyze(token, source="logs/build-77.txt:120")
        self.assertEqual(data["sources"], ["github.com/acme/app@1a2b/deploy/ci.env:4", "logs/build-77.txt:120"])
        text = self.client.get(f"/api/findings/{data['id']}/report/").json()["text"]
        self.assertIn("Found at:", text)
        self.assertIn("logs/build-77.txt:120", text)

    def test_source_cannot_add_report_lines(self):
        data = self.analyze(make_token(), source="a.env:1\nRisk: NONE")
        self.assertEqual(data["sources"], ["a.env:1Risk: NONE"])

    def test_source_must_be_text(self):
        self.assertEqual(self.post(credential=make_token(), source=5).status_code, 400)


@override_settings(N8N_WEBHOOK_URL="https://n8n.example.com/webhook/kp", N8N_WEBHOOK_SECRET="s3",
                   APP_BASE_URL="https://kubeproof.example.com")
class AlertTests(KubeProofTestCase):
    def run_analyze(self, credential, **body):
        with patch("findings.notify.requests.post") as post, self.captureOnCommitCallbacks(execute=True):
            data = self.analyze(credential, **body)
        return data, post

    def test_critical_finding_alerts_once_without_the_secret(self):
        config = kubeconfig(user=ADMIN)
        data, post = self.run_analyze(config, source="infra/admin.conf:1")
        self.assertEqual(post.call_count, 1)
        body = post.call_args.kwargs["json"]
        self.assertEqual((body["risk"], body["url"]), ("critical", f"https://kubeproof.example.com/findings/{data['id']}"))
        self.assertEqual(post.call_args.kwargs["headers"], {"X-KubeProof-Secret": "s3"})
        sent = json.dumps(body)
        self.assertNotIn(ADMIN["client-key-data"][:40], sent)
        self.assertNotIn(data["fingerprint"], sent)
        _, again = self.run_analyze(config)
        again.assert_not_called()  # already urgent: no second alert

    def test_low_finding_does_not_alert(self):
        _, post = self.run_analyze(make_token(hours=-1))
        post.assert_not_called()

    def test_alert_failure_does_not_break_analysis(self):
        import requests
        with patch("findings.notify.requests.post", side_effect=requests.ConnectionError), \
                self.assertLogs("findings.notify", "WARNING"), self.captureOnCommitCallbacks(execute=True):
            self.analyze(kubeconfig(user=ADMIN))
        self.assertEqual(Finding.objects.count(), 1)


class SampleTests(KubeProofTestCase):
    def test_every_sample_analyzes_and_matches_what_it_promises(self):
        listed = self.client.get("/api/samples/").json()
        self.assertGreaterEqual(len(listed), 6)
        expected = {"legacy-token": "high", "admin-kubeconfig": "critical", "eks-cli-kubeconfig": "low",
                    "kind-kubeconfig": "low", "static-token-kubeconfig": "high", "old-eks-token": "low"}
        risks = {}
        for sample in listed:
            with patch("findings.verify.requests.get") as get:
                risks[sample["id"]] = self.analyze(sample["credential"], source=f"sample:{sample['id']}")["risk"]
                get.assert_not_called()  # samples never reach out to anyone
        for sample_id, risk in expected.items():
            self.assertEqual(risks[sample_id], risk, sample_id)

    def test_missing_sample_files_are_skipped(self):
        ids = [s["id"] for s in samples.load()]
        self.assertNotIn("gke-expired", ids)  # the team adds this file from its own cluster


class ProductionSettingsTests(KubeProofTestCase):
    def test_app_boots_like_on_a_server(self):
        """Load the app the way gunicorn does, in a fresh process: catches import cycles."""
        import subprocess
        import sys
        from pathlib import Path
        code = ("import os; os.environ['DJANGO_SETTINGS_MODULE'] = 'config.settings'; "
                "from config.wsgi import application; from django.test import Client; "
                "print(Client(HTTP_HOST='localhost').get('/api/samples/').status_code)")
        import os
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SSOJET_", "PRODUCTION"))}
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                                cwd=Path(__file__).resolve().parent.parent, env={**env, "KUBEPROOF_NO_DOTENV": "1"})
        self.assertEqual(result.stdout.strip(), "200", result.stderr[-2000:])

    def test_production_needs_a_secret_key_and_sign_in(self):
        import os
        import subprocess
        import sys
        from pathlib import Path
        code = "import django, os; os.environ['DJANGO_SETTINGS_MODULE'] = 'config.settings'; django.setup()"
        base = {k: v for k, v in os.environ.items()
                if k not in ("SECRET_KEY", "ALLOW_NO_SIGN_IN", "APP_BASE_URL") and not k.startswith("SSOJET_")}
        base["KUBEPROOF_NO_DOTENV"] = "1"  # your own backend/.env must not change this test
        sso = {"SSOJET_DOMAIN": "x.auth.ssojet.com", "SSOJET_CLIENT_ID": "a", "SSOJET_CLIENT_SECRET": "b",
               "SSOJET_SESSION_KEY": "c" * 32}
        for env, words in [({"PRODUCTION": "1"}, "SECRET_KEY"),
                           ({"PRODUCTION": "1", "SECRET_KEY": "x" * 50}, "SSOJET_"),
                           ({"PRODUCTION": "1", "SECRET_KEY": "x" * 50, **sso}, "APP_BASE_URL"),
                           ({"SSOJET_DOMAIN": "x.auth.ssojet.com"}, "half set up")]:
            result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                                    cwd=Path(__file__).resolve().parent.parent, env={**base, **env})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(words, result.stderr)

    def test_errors_are_json(self):
        response = self.client.get("/api/nope/")
        self.assertEqual(response.status_code, 404)
        self.assertIn("error", response.json())


class EvaluationTests(KubeProofTestCase):
    def test_every_kind_of_credential_gets_the_expected_verdict_with_no_network(self):
        import io
        import tempfile
        from pathlib import Path

        from django.core.management import call_command

        from .management.commands.evaluate import CASES
        out = tempfile.NamedTemporaryFile(suffix=".md", delete=False)
        out.close()
        call_command("evaluate", output=out.name, stdout=io.StringIO())  # raises on any mismatch
        text = Path(out.name).read_text(encoding="utf-8")
        self.assertIn(f"**{len(CASES)} of {len(CASES)}**", text)
        self.assertIn("**0 network connections**", text)


class OneServerTests(KubeProofTestCase):
    def test_the_server_can_serve_the_built_site_next_to_the_api(self):
        """Boots a fresh server the way the container does, with FRONTEND_DIST set."""
        import json
        import os
        import subprocess
        import sys
        import tempfile
        from pathlib import Path

        site = Path(tempfile.mkdtemp())
        (site / "assets").mkdir()
        (site / "index.html").write_text("<!doctype html><title>KubeProof</title>")
        (site / "assets" / "index-AbCd1234.js").write_text("console.log(1)")
        code = (
            "import os, json; os.environ['DJANGO_SETTINGS_MODULE'] = 'config.settings'\n"
            "from config.wsgi import application; from django.test import Client\n"
            "c = Client(HTTP_HOST='localhost'); out = {}\n"
            "for path in ['/', '/findings/3', '/assets/index-AbCd1234.js', '/api/health/', '/api/nope/']:\n"
            "    r = c.get(path); out[path] = [r.status_code, r.get('Content-Type', ''), r.get('Cache-Control', '')]\n"
            "print(json.dumps(out))\n")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SSOJET_", "PRODUCTION"))}
        env.update(KUBEPROOF_NO_DOTENV="1", FRONTEND_DIST=str(site))
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                                cwd=Path(__file__).resolve().parent.parent, env=env)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        out = json.loads(result.stdout.strip().splitlines()[-1])
        for page in ("/", "/findings/3"):
            self.assertEqual(out[page][:2], [200, "text/html; charset=utf-8"], page)
            self.assertEqual(out[page][2], "no-store", page)  # the page itself is never cached
        self.assertEqual(out["/assets/index-AbCd1234.js"][0], 200)
        self.assertIn("immutable", out["/assets/index-AbCd1234.js"][2])  # hashed files are cached forever
        self.assertEqual(out["/api/health/"][0], 200)
        self.assertEqual(out["/api/nope/"][:2], [404, "application/json"])  # the API keeps its JSON errors
