package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type vector struct {
	SeedB64      string         `json:"seed_b64"`
	PublicKeyB64 string         `json:"public_key_b64"`
	KeyID        string         `json:"key_id"`
	PayloadType  string         `json:"payload_type"`
	Payload      map[string]any `json:"payload"`
	PayloadB64   string         `json:"payload_b64"`
	PAEB64       string         `json:"pae_b64"`
	SignatureB64 string         `json:"signature_b64"`
	Request      struct {
		Method, Path, Timestamp, Nonce string
		BodyB64                        string `json:"body_b64"`
		SignatureB64                   string `json:"signature_b64"`
	} `json:"request"`
}

func loadVector(t *testing.T) (vector, ed25519.PrivateKey) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "dsse-vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	seed, _ := base64.StdEncoding.DecodeString(v.SeedB64)
	return v, ed25519.NewKeyFromSeed(seed)
}

// The Python server and this agent must agree byte for byte, or no report would verify.
func TestSharedVectorMatchesTheServer(t *testing.T) {
	v, key := loadVector(t)
	// encoding/json reads numbers as float64; the server sends ints, so normalise like the agent does
	v.Payload["finding_id"] = int(v.Payload["finding_id"].(float64))
	v.Payload["v"] = int(v.Payload["v"].(float64))
	env, err := sign(key, v.PayloadType, v.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if env.Payload != v.PayloadB64 {
		t.Fatalf("payload bytes differ from the server's:\n%s\n%s", env.Payload, v.PayloadB64)
	}
	if env.Signatures[0].Sig != v.SignatureB64 || env.Signatures[0].KeyID != v.KeyID {
		t.Fatal("signature or key ID differs from the server's")
	}
	body, _ := base64.StdEncoding.DecodeString(v.PayloadB64)
	if base64.StdEncoding.EncodeToString(pae(v.PayloadType, body)) != v.PAEB64 {
		t.Fatal("PAE differs from the server's")
	}
	r := v.Request
	reqBody, _ := base64.StdEncoding.DecodeString(r.BodyB64)
	sig := ed25519.Sign(key, requestMessage(r.Method, r.Path, r.Timestamp, r.Nonce, reqBody))
	if base64.StdEncoding.EncodeToString(sig) != r.SignatureB64 {
		t.Fatal("request signature differs from the server's")
	}
	if _, err := open(env, key.Public().(ed25519.PublicKey), v.PayloadType); err != nil {
		t.Fatal(err)
	}
	env.Payload = base64.StdEncoding.EncodeToString([]byte(`{"verdict":"alive"}`))
	if _, err := open(env, key.Public().(ed25519.PublicKey), v.PayloadType); err == nil {
		t.Fatal("a changed payload must not verify")
	}
}

func TestEveryDecision(t *testing.T) {
	for _, row := range runScenarios() {
		if !row.OK {
			t.Errorf("%s: expected %s, got %s (%s)", row.Name, row.Expected, row.Got, row.Reason)
		}
		if row.FalseDead {
			t.Errorf("%s: a live credential was called dead", row.Name)
		}
	}
}

func TestNamesFromTheServerCannotEscapeThePath(t *testing.T) {
	f := newFakeCluster()
	server, k := f.start()
	defer server.Close()
	c := &checker{kube: k, kills: &killBudget{perHour: 10}, now: time.Now}
	for _, bad := range []string{"../../secrets/x", "a/b", "UPPER", "", strings.Repeat("a", 300)} {
		r := c.evaluate(check{Kind: "bound_pod", Namespace: bad, ServiceAccount: bound{"api", "1"}, Pod: &bound{"p", "1"}})
		if r.Verdict != "unknown" {
			t.Errorf("namespace %q: got %s, want unknown", bad, r.Verdict)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("no request should have been made, got %v", f.calls)
	}
}

func TestKillBudget(t *testing.T) {
	b := &killBudget{perHour: 2}
	now := time.Now()
	if !b.take(now) || !b.take(now) || b.take(now) {
		t.Fatal("the third kill in an hour must be refused")
	}
	if !b.take(now.Add(61 * time.Minute)) {
		t.Fatal("an hour later, kills are allowed again")
	}
}

func TestServerAddressRules(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://kubeproof.example.com": true, "http://127.0.0.1:8000": true, "http://localhost:8000": true,
		"http://kubeproof.example.com": false, "https://user:pw@kubeproof.example.com": false, "ftp://x": false, "": false,
	} {
		if err := checkServer(raw); (err == nil) != ok {
			t.Errorf("%q: allowed=%t, want %t", raw, err == nil, ok)
		}
	}
}

func TestConfigIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := saveConfig(path, config{Server: "https://x.example", AgentID: "a", Seed: base64.StdEncoding.EncodeToString(priv.Seed())}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows has no Unix permission bits: there the file is private through the user's folder.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("config permissions are %v, want 0600", info.Mode().Perm())
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if key, err := c.key(); err != nil || !key.Equal(priv) {
		t.Fatal("the key did not survive a save and load")
	}
}

// fakeKubeProof checks the agent's request signatures the way the server does.
type fakeKubeProof struct {
	t       *testing.T
	pub     ed25519.PublicKey
	checks  []check
	reports []map[string]any
}

func (s *fakeKubeProof) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	sig, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-KubeProof-Signature"))
	message := requestMessage(r.Method, r.URL.RequestURI(), r.Header.Get("X-KubeProof-Timestamp"), r.Header.Get("X-KubeProof-Nonce"), body)
	if !ed25519.Verify(s.pub, message, sig) {
		writeJSON(w, 401, map[string]string{"error": "bad signature"})
		return
	}
	switch r.URL.Path {
	case "/api/agent/work/":
		writeJSON(w, 200, map[string]any{"checks": s.checks, "poll_seconds": 30})
	case "/api/agent/report/":
		var in struct {
			Envelope envelope `json:"envelope"`
		}
		_ = json.Unmarshal(body, &in)
		payload, err := open(in.Envelope, s.pub, attestationType)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		var p map[string]any
		_ = json.Unmarshal(payload, &p)
		s.reports = append(s.reports, p)
		writeJSON(w, 200, map[string]any{"liveness": "dead"})
	default:
		writeJSON(w, 404, map[string]string{"error": "no"})
	}
}

func TestOneRoundEndToEnd(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cluster := newFakeCluster()
	cluster.put("serviceaccounts", "ci", "deployer", "sa-2", nil)
	clusterServer, k := cluster.start()
	defer clusterServer.Close()
	kp := &fakeKubeProof{t: t, pub: pub, checks: []check{{CheckID: "1.abc", FindingID: 42, Kind: "legacy_secret",
		Namespace: "ci", ServiceAccount: bound{"deployer", "sa-2"}, LegacySecret: "gone-token", MatchSalt: salt, MatchHash: salted("x")}}}
	kpServer := httptest.NewServer(kp)
	defer kpServer.Close()
	a := &api{base: kpServer.URL, id: keyID(pub), key: priv, now: time.Now}
	c := &checker{kube: k, kills: &killBudget{perHour: 10}, now: time.Now}
	var out bytes.Buffer
	if _, err := round(a, c, &out); err != nil {
		t.Fatal(err)
	}
	if len(kp.reports) != 1 {
		t.Fatalf("expected one report, got %d", len(kp.reports))
	}
	got := kp.reports[0]
	if got["verdict"] != "dead" || got["check_id"] != "1.abc" || got["finding_id"].(float64) != 42 || got["v"].(float64) != 1 {
		t.Fatalf("unexpected report: %v", got)
	}
	if !strings.Contains(out.String(), "finding 42 (legacy_secret): dead") {
		t.Fatalf("unexpected output: %s", out.String())
	}
	// a request signed by another key is refused
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	a.key = other
	if _, err := a.work(); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected a 401, got %v", err)
	}
}

func TestVerifyCertificate(t *testing.T) {
	serverPub, serverPriv, _ := ed25519.GenerateKey(rand.Reader)
	agentPub, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	observation, _ := sign(agentPriv, attestationType, map[string]any{"verdict": "dead", "reason": "Secret gone", "at": "2027-01-01T00:00:00Z"})
	statement := map[string]any{
		"_type": "urn:kubeproof:death-certificate:v1", "verdict": "dead", "proven_by": "owner",
		"subject":  map[string]any{"fingerprint": "abc", "credential_type": "sa_token"},
		"reasons":  []any{"The Secret is gone."},
		"evidence": map[string]any{"agent": map[string]any{"key_id": keyID(agentPub), "name": "a", "public_key": base64.StdEncoding.EncodeToString(agentPub)}, "attestation": observation},
		"ledger":   map[string]any{"seq": 3, "entry_hash": "ff"}, "logged_in_with_the_credential": false, "time_to_dead_seconds": 600,
	}
	env, _ := sign(serverPriv, certificateType, statement)
	dir := t.TempDir()
	write := func(name string, v any) string {
		data, _ := json.Marshal(v)
		path := filepath.Join(dir, name)
		_ = os.WriteFile(path, data, 0o600)
		return path
	}
	good := write("good.json", map[string]any{"envelope": env, "server_key": map[string]any{"public_key": base64.StdEncoding.EncodeToString(serverPub)}})
	var out bytes.Buffer
	if code := run([]string{"verify", "-key", base64.StdEncoding.EncodeToString(serverPub), good}, &out, io.Discard); code != 0 {
		t.Fatalf("a good certificate failed: %s", out.String())
	}
	if !strings.Contains(out.String(), "Verdict:   dead (proven by owner)") || !strings.Contains(out.String(), "Secret gone") {
		t.Fatalf("unexpected output: %s", out.String())
	}
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	forged, _ := sign(stranger, certificateType, statement)
	bad := write("bad.json", map[string]any{"envelope": forged})
	out.Reset()
	if code := run([]string{"verify", "-key", base64.StdEncoding.EncodeToString(serverPub), bad}, &out, io.Discard); code != 1 {
		t.Fatalf("a forged certificate passed: %s", out.String())
	}
	revoked := write("revoked.json", map[string]any{"envelope": env, "revoked_at": "2027-01-02", "revoked_reason": "still works"})
	if code := run([]string{"verify", "-key", base64.StdEncoding.EncodeToString(serverPub), revoked}, io.Discard, io.Discard); code != 1 {
		t.Fatal("a withdrawn certificate must not pass")
	}
}
