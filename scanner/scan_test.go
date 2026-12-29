package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func fakeToken(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(claims)) + "." + enc([]byte("sig"))
}

var (
	kubeToken   = fakeToken(`{"iss":"demo","sub":"system:serviceaccount:default:demo","exp":1}`)
	legacyToken = fakeToken(`{"iss":"kubernetes/serviceaccount","sub":"system:serviceaccount:kube-system:ci"}`)
	b64         = base64.StdEncoding.EncodeToString
)

func eksToken(signed time.Time) string {
	u := "https://sts.ap-south-1.amazonaws.com/?Action=GetCallerIdentity&X-Amz-Date=" +
		signed.UTC().Format("20060102T150405Z") + "&X-Amz-Expires=60&X-Amz-Signature=00"
	return "k8s-aws-v1." + base64.RawURLEncoding.EncodeToString([]byte(u))
}

func kubeconfig(user string) string {
	return "apiVersion: v1\nkind: Config\nclusters:\n- name: prod\n  cluster:\n    server: https://api.example.com\n" +
		"contexts:\n- name: prod\n  context: {cluster: prod, user: prod}\ncurrent-context: prod\n" +
		"users:\n- name: prod\n  user:\n" + user + "\n"
}

func write(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func scanOne(t *testing.T, name, text string) []Finding {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, name, []byte(text))
	found, _, err := scanDir(dir, ".kubeproofignore")
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestScanFindsAndHidesSecrets(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "ci.env", []byte("A=1\nTOKEN="+kubeToken+"\n"))
	write(t, dir, "config.yaml", []byte("kind: Config\r\nclusters:\r\n- name: a\r\nusers:\r\n- user:\r\n    client-key-data: c2VjcmV0\r\n"))
	write(t, dir, "other.txt", []byte(fakeToken(`{"sub":"someone"}`)))
	write(t, dir, "node_modules/x.js", []byte(kubeToken))
	var out, errOut bytes.Buffer
	if code := run([]string{dir}, &out, &errOut); code != 1 {
		t.Fatalf("exit code %d: %s", code, errOut.String())
	}
	text := out.String()
	if !strings.Contains(text, "2 credential(s)") || !strings.Contains(text, "ci.env:2") {
		t.Fatal(text)
	}
	for _, secret := range append(strings.Split(kubeToken, "."), "c2VjcmV0") {
		if strings.Contains(text, secret) {
			t.Fatal("secret was printed")
		}
	}
}

func TestUTF16File(t *testing.T) {
	data := []byte{0xFF, 0xFE}
	for _, unit := range utf16.Encode([]rune(kubeToken + "\r\n")) {
		data = append(data, byte(unit), byte(unit>>8))
	}
	dir := t.TempDir()
	write(t, dir, "token.txt", data)
	found, _, err := scanDir(dir, "")
	if err != nil || len(found) != 1 || !found[0].Expired {
		t.Fatal(found, err)
	}
}

func TestBase64ServiceAccountSecret(t *testing.T) {
	secret := "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/service-account-token\nmetadata:\n  name: ci\n" +
		"data:\n  namespace: " + b64([]byte("kube-system")) + "\n  token: " + b64([]byte(legacyToken)) + "\n"
	found := scanOne(t, "k8s/secret.yaml", secret)
	if len(found) != 1 {
		t.Fatalf("want 1 finding, got %+v", found)
	}
	f := found[0]
	if f.Type != "sa_token" || f.Encoding != "base64" || f.Line != 8 || f.Issuer != "kubernetes/serviceaccount" {
		t.Fatalf("%+v", f)
	}
	if f.secret != legacyToken || f.Fingerprint != fingerprint(legacyToken) {
		t.Fatal("the decoded token is what gets sent and fingerprinted")
	}
}

func TestBase64KubeconfigInCIVariable(t *testing.T) {
	config := kubeconfig("    token: s3cr3t-static-token-value")
	found := scanOne(t, ".github/workflows/deploy.yml", "env:\n  KUBE_CONFIG_DATA: "+b64([]byte(config))+"\n")
	if len(found) != 1 || found[0].Type != "kubeconfig" || found[0].Encoding != "base64" {
		t.Fatalf("%+v", found)
	}
	if !strings.HasPrefix(found[0].secret, "apiVersion: v1") {
		t.Fatal("the decoded kubeconfig is what gets sent")
	}
}

func TestKubeconfigInsideOtherYAML(t *testing.T) {
	config := kubeconfig("    client-certificate-data: Y2VydA==\n    client-key-data: a2V5")
	var indented strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(config), "\n") {
		indented.WriteString("    " + l + "\n")
	}
	text := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: deployer\ndata:\n  config: |\n" + indented.String() + "  other: 1\n"
	found := scanOne(t, "charts/values.yaml", text)
	if len(found) != 1 || found[0].Type != "kubeconfig" || found[0].Line != 7 {
		t.Fatalf("%+v", found)
	}
	body := found[0].secret
	if !strings.HasPrefix(body, "apiVersion: v1\nkind: Config\nclusters:") || strings.Contains(body, "ConfigMap") || strings.Contains(body, "other: 1") {
		t.Fatalf("the kubeconfig should be cut out and dedented:\n%s", body)
	}
	if found[0].Fingerprint != fingerprint("a2V5") {
		t.Fatal("kubeconfigs are fingerprinted by their client key, like the backend")
	}
}

func TestKubeconfigWithoutSecretIsIgnored(t *testing.T) {
	config := kubeconfig("    exec:\n      command: aws\n      args: [eks, get-token, --cluster-name, prod]")
	if found := scanOne(t, "kube/config.yaml", config); len(found) != 0 {
		t.Fatalf("an exec-only kubeconfig holds no secret: %+v", found)
	}
}

func TestOtherKeysBeforeKubeconfigAreLeftOut(t *testing.T) {
	text := "items:\n- a\nfoo:\n  bar: 1\n" + kubeconfig("    token: s3cr3t-static-token-value") + "---\nkind: Other\n"
	found := scanOne(t, "multi.yaml", text)
	if len(found) != 1 {
		t.Fatalf("%+v", found)
	}
	body := found[0].secret
	if !strings.HasPrefix(body, "apiVersion: v1") || strings.Contains(body, "kind: Other") || strings.Contains(body, "bar: 1") {
		t.Fatalf("%s", body)
	}
}

func TestSameTokenIsOneFindingAndMatchesBackendFingerprint(t *testing.T) {
	text := kubeconfig("    token: \""+kubeToken+"\"") + "\n# copy: " + kubeToken + "\n"
	found := scanOne(t, "both.yaml", text)
	if len(found) != 1 || found[0].Fingerprint != fingerprint(kubeToken) {
		t.Fatalf("%+v", found)
	}
	if found[0].Issuer != "demo" || !found[0].Expired {
		t.Fatalf("the token inside the kubeconfig is read too: %+v", found[0])
	}
}

func TestEKSTokens(t *testing.T) {
	old, fresh := eksToken(time.Now().Add(-time.Hour)), eksToken(time.Now().Add(-time.Minute))
	found := scanOne(t, "build.log", "Authorization: Bearer "+old+"\nretry\nBearer "+fresh+"\n")
	if len(found) != 2 || found[0].Type != "eks_token" || !found[0].Expired || found[1].Expired || found[1].Line != 3 {
		t.Fatalf("%+v", found)
	}
	if got := scanOne(t, "bad.txt", "k8s-aws-v1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); len(got) != 0 {
		t.Fatalf("not a real EKS token: %+v", got)
	}
}

func TestIgnoreFile(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".kubeproofignore", []byte("# demo data\nsamples/\ndocs/example.env\n"))
	write(t, dir, "samples/a.txt", []byte(kubeToken))
	write(t, dir, "docs/example.env", []byte(kubeToken))
	write(t, dir, "docs/real.env", []byte(kubeToken))
	found, _, err := scanDir(dir, ".kubeproofignore")
	if err != nil || len(found) != 1 || found[0].File != "docs/real.env" {
		t.Fatalf("%+v %v", found, err)
	}
	// Without the list, every place is reported. The backend merges them into one finding.
	if all, _, _ := scanDir(dir, ""); len(all) != 3 {
		t.Fatalf("%+v", all)
	}
}

func TestNoSecretInOutput(t *testing.T) {
	dir := t.TempDir()
	key := "a2V5LXNob3VsZC1uZXZlci1iZS1wcmludGVk"
	config := kubeconfig("    client-certificate-data: Y2VydA==\n    client-key-data: " + key)
	write(t, dir, "plain.yaml", []byte(config))
	write(t, dir, "hidden.env", []byte("KUBE_CONFIG_DATA="+b64([]byte(config))+"\n"))
	write(t, dir, "secret.yaml", []byte("data:\n  token: "+b64([]byte(legacyToken))+"\n"))
	for _, args := range [][]string{{dir}, {"-json", dir}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 1 {
			t.Fatalf("exit %d: %s", code, errOut.String())
		}
		for _, secret := range append(strings.Split(legacyToken, "."), key, b64([]byte(config))[:40], b64([]byte(legacyToken))[:40]) {
			if strings.Contains(out.String(), secret) {
				t.Fatalf("%v printed a secret", args)
			}
		}
	}
}

func TestSendIncludesSourceAndNeverFollowsRedirects(t *testing.T) {
	var got []map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere/analyze/" {
			t.Error("followed a redirect")
		}
		if r.URL.Path != "/api/analyze/" {
			http.Redirect(w, r, "/elsewhere/analyze/", http.StatusTemporaryRedirect)
			return
		}
		var body map[string]string
		data, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(data, &body); err != nil {
			t.Error(err)
		}
		got = append(got, body)
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"signature":"not_checked","ca_match":"not_checked","status":"unknown","risk":"high","owners":[{"name":"acme.com","confidence":"low"}]}`)
	}))
	defer server.Close()

	dir := t.TempDir()
	write(t, dir, "k8s/secret.yaml", []byte("data:\n  token: "+b64([]byte(legacyToken))+"\n"))
	var out, errOut bytes.Buffer
	code := run([]string{"-send", "-api", server.URL + "/api", "-source-prefix", "github.com/acme/app@1a2b/", dir}, &out, &errOut)
	if code != 1 || len(got) != 1 {
		t.Fatalf("exit %d, %d requests: %s %s", code, len(got), out.String(), errOut.String())
	}
	if got[0]["credential"] != legacyToken || got[0]["source"] != "github.com/acme/app@1a2b/k8s/secret.yaml:2 (base64)" {
		t.Fatalf("%v", got[0])
	}
	if !strings.Contains(out.String(), "risk         high") || !strings.Contains(out.String(), "owner guess  acme.com (low)") {
		t.Fatal(out.String())
	}

	out.Reset()
	if code := run([]string{"-send", "-api", server.URL + "/other", dir}, &out, &errOut); code != 2 {
		t.Fatalf("a redirect must fail the send, got exit %d", code)
	}
}

func TestOnlyLocalBackend(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:8000/api", "http://localhost:8000/api", "http://[::1]:8000/api"} {
		if err := checkAPI(ok); err != nil {
			t.Error(ok, err)
		}
	}
	for _, bad := range []string{"https://evil.example/api", "http://localhost.evil.example", "http://127.0.0.1@evil.example",
		"ftp://localhost", "http://user:pw@127.0.0.1:8000/api"} {
		if checkAPI(bad) == nil {
			t.Error("allowed", bad)
		}
	}
}

func TestHostedBackendNeedsOptInHTTPSAndKey(t *testing.T) {
	if checkAPIRemote("https://kubeproof.example.com/api", false) == nil {
		t.Error("a hosted backend was allowed without -allow-remote")
	}
	if checkAPIRemote("http://kubeproof.example.com/api", true) == nil {
		t.Error("plain http to a hosted backend was allowed")
	}
	if err := checkAPIRemote("https://kubeproof.example.com/api", true); err != nil {
		t.Error(err)
	}
	var errOut bytes.Buffer
	if code := run([]string{"-send", "-allow-remote", "-api", "https://kubeproof.example.com/api", t.TempDir()}, io.Discard, &errOut); code != 2 ||
		!strings.Contains(errOut.String(), "-key") {
		t.Errorf("-allow-remote without a key must refuse: exit %d, %s", code, errOut.String())
	}
}

func TestSendCarriesTheWorkspaceKey(t *testing.T) {
	var auth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"signature":"verified","ca_match":"not_checked","status":"possibly_live","liveness":"possibly_live","risk":"high","owners":[]}`)
	}))
	defer server.Close()
	dir := t.TempDir()
	write(t, dir, "token.txt", []byte(legacyToken))
	var out bytes.Buffer
	run([]string{"-send", "-key", "kp_test", "-api", server.URL + "/api", dir}, &out, io.Discard)
	if auth != "Bearer kp_test" {
		t.Fatalf("Authorization header was %q", auth)
	}
	if !strings.Contains(out.String(), "alive?       possibly_live") {
		t.Fatal(out.String())
	}
}

func TestDemoFolder(t *testing.T) {
	found, _, err := scanDir("testdata/demo", ".kubeproofignore")
	if err != nil {
		t.Skip("no demo folder")
	}
	types := map[string]int{}
	for _, f := range found {
		types[f.Type]++
	}
	// the Secret, the CI variable and the Helm values; the build log's EKS token; not the aws-CLI kubeconfig
	if len(found) != 4 || types["kubeconfig"] != 2 || types["sa_token"] != 1 || types["eks_token"] != 1 {
		t.Fatalf("%+v", found)
	}
}

// FuzzScanText checks that no input can crash the scanner or make it print a secret.
func FuzzScanText(f *testing.F) {
	f.Add(kubeconfig("    token: s3cr3t-static-token-value"))
	f.Add("data:\n  token: " + b64([]byte(legacyToken)) + "\n")
	f.Add("  clusters:\n  users:\n  - user:\n      token: x\n")
	f.Add("clusters:\n" + strings.Repeat(" ", 3) + "users:\n")
	f.Add(eksToken(time.Now()))
	f.Fuzz(func(t *testing.T, text string) {
		for _, finding := range scanText("f.txt", text) {
			if finding.Fingerprint != fingerprint(finding.secret) && finding.Type != "kubeconfig" {
				t.Fatalf("token fingerprint must be its SHA-256: %+v", finding)
			}
			out, err := json.Marshal(finding)
			if err != nil {
				t.Fatal(err)
			}
			if len(finding.secret) > 8 && strings.Contains(string(out), finding.secret) {
				t.Fatalf("secret in JSON: %s", out)
			}
		}
	})
}

func TestSARIFForGitHubCodeScanning(t *testing.T) {
	dir := t.TempDir()
	key := "a2V5LXNob3VsZC1uZXZlci1iZS1wcmludGVk"
	write(t, dir, "deploy/kube.yaml", []byte(kubeconfig("    client-certificate-data: Y2VydA==\n    client-key-data: "+key)))
	write(t, dir, "ci/secret.yaml", []byte("data:\n  token: "+b64([]byte(legacyToken))+"\n"))
	sarifFile := filepath.Join(t.TempDir(), "out.sarif")
	var out, errOut bytes.Buffer
	if code := run([]string{"-sarif", sarifFile, dir}, &out, &errOut); code != 1 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	raw, err := os.ReadFile(sarifFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range append(strings.Split(legacyToken, "."), key, b64([]byte(legacyToken))[:40]) {
		if strings.Contains(string(raw), secret) {
			t.Fatal("the SARIF file contains a secret")
		}
	}
	var log sarifLog
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) != 2 {
		t.Fatalf("unexpected SARIF: %s", raw)
	}
	rules := map[string]bool{}
	for _, r := range log.Runs[0].Tool.Driver.Rules {
		rules[r.ID] = true
	}
	uris := map[string]bool{}
	for _, r := range log.Runs[0].Results {
		if !rules[r.RuleID] {
			t.Fatalf("result uses undeclared rule %s", r.RuleID)
		}
		loc := r.Locations[0].PhysicalLocation
		if loc.Region.StartLine < 1 || loc.ArtifactLocation.URIBaseID != "%SRCROOT%" {
			t.Fatalf("bad location: %+v", loc)
		}
		uris[loc.ArtifactLocation.URI] = true
		if len(r.PartialFingerprints["kubeproofFingerprint/v1"]) != 16 {
			t.Fatal("expected a 16-character fingerprint prefix")
		}
	}
	if !uris["deploy/kube.yaml"] || !uris["ci/secret.yaml"] {
		t.Fatalf("paths should be relative to the scanned folder with /: %v", uris)
	}

	// A clean folder still writes a valid, empty report, so the upload step never fails.
	clean := t.TempDir()
	write(t, clean, "README.md", []byte("nothing here"))
	if code := run([]string{"-sarif", sarifFile, clean}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d on a clean folder", code)
	}
	raw, _ = os.ReadFile(sarifFile)
	if err := json.Unmarshal(raw, &log); err != nil || len(log.Runs[0].Results) != 0 {
		t.Fatalf("expected an empty result list: %s", raw)
	}
}

func TestSARIFPathsAreRelativeToWhereTheScanRan(t *testing.T) {
	for _, c := range []struct{ root, file, want string }{
		{".", "ci/a.env", "ci/a.env"},
		{"services/api", "a.env", "services/api/a.env"},
		{"./services/api/", "k/b.yaml", "services/api/k/b.yaml"},
		{"/abs/folder", "a.env", "a.env"},
		{"../elsewhere", "a.env", "a.env"},
	} {
		if got := sarifURI(c.root, c.file); got != c.want {
			t.Errorf("sarifURI(%q, %q) = %q, want %q", c.root, c.file, got, c.want)
		}
	}
}
