package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// config is what `kubeproof-agent enroll` writes. It holds the agent's private key, so it
// is written with 0600 permissions; in a cluster it lives in a Secret only the agent reads.
type config struct {
	Server    string    `json:"server"`
	AgentID   string    `json:"agent_id"`
	Seed      string    `json:"seed"` // base64 of the 32-byte Ed25519 seed
	ClusterID int       `json:"cluster_id"`
	CanKill   bool      `json:"can_kill"`
	ServerKey serverKey `json:"server_key"`
}

type serverKey struct {
	KeyID     string `json:"keyid"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
}

func (c config) key() (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(c.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("the config's seed is not a 32-byte Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func loadConfig(path string) (config, error) {
	var c config
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("%s is not an agent config: %w", path, err)
	}
	return c, checkServer(c.Server)
}

func saveConfig(path string, c config) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// checkServer allows plain http only to this computer: everywhere else the agent must
// know it is talking to the real KubeProof, because KubeProof asks it what to check.
func checkServer(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return errors.New("-server must be a plain URL like https://kubeproof.example.com")
	}
	if u.Scheme == "https" {
		return nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
		return nil
	}
	return errors.New("-server must use https (plain http is only allowed for localhost)")
}

var apiClient = &http.Client{
	Timeout: 30 * time.Second,
	// Never follow a redirect: a signed request is for one address only.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// api talks to KubeProof as one enrolled agent. Every request is signed:
//
//	"KUBEPROOF-AGENT-V1\n" METHOD "\n" PATH "\n" TIMESTAMP "\n" NONCE "\n" hex(SHA-256(body))
type api struct {
	base string
	id   string
	key  ed25519.PrivateKey
	now  func() time.Time
}

func requestMessage(method, path, timestamp, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(strings.Join([]string{"KUBEPROOF-AGENT-V1", method, path, timestamp, nonce, hex.EncodeToString(sum[:])}, "\n"))
}

func (a *api) do(method, path string, body []byte, out any) error {
	target, err := url.Parse(strings.TrimRight(a.base, "/") + path)
	if err != nil {
		return err
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return err
	}
	nonce, timestamp := hex.EncodeToString(nonceBytes), strconv.FormatInt(a.now().Unix(), 10)
	signed := target.EscapedPath()
	if target.RawQuery != "" {
		signed += "?" + target.RawQuery
	}
	req, err := http.NewRequest(method, target.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-KubeProof-Agent", a.id)
	req.Header.Set("X-KubeProof-Timestamp", timestamp)
	req.Header.Set("X-KubeProof-Nonce", nonce)
	req.Header.Set("X-KubeProof-Signature", base64.StdEncoding.EncodeToString(
		ed25519.Sign(a.key, requestMessage(method, signed, timestamp, nonce, body))))
	res, err := apiClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		var problem struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &problem)
		return fmt.Errorf("KubeProof answered %s: %s", res.Status, problem.Error)
	}
	return json.Unmarshal(data, out)
}

type workResponse struct {
	Checks      []check `json:"checks"`
	PollSeconds int     `json:"poll_seconds"`
	KillPolicy  string  `json:"kill_policy"`
}

func (a *api) work() (workResponse, error) {
	var w workResponse
	return w, a.do(http.MethodGet, "/api/agent/work/", nil, &w)
}

type reportResponse struct {
	Liveness    string  `json:"liveness"`
	Pending     *string `json:"pending"`
	Certificate *string `json:"certificate"`
}

func (a *api) report(env envelope) (reportResponse, error) {
	var r reportResponse
	body, err := json.Marshal(map[string]any{"envelope": env})
	if err != nil {
		return r, err
	}
	return r, a.do(http.MethodPost, "/api/agent/report/", body, &r)
}

type enrollResponse struct {
	AgentID string `json:"agent_id"`
	Cluster struct {
		ID        int    `json:"id"`
		OwnerName string `json:"owner_name"`
	} `json:"cluster"`
	ServerKey serverKey `json:"server_key"`
}

func enrollAt(server, code, name string, canKill bool, pub ed25519.PublicKey) (enrollResponse, error) {
	var out enrollResponse
	body, _ := json.Marshal(map[string]any{
		"code": code, "public_key": base64.StdEncoding.EncodeToString(pub), "name": name,
		"version": version, "can_kill": canKill,
	})
	res, err := apiClient.Post(strings.TrimRight(server, "/")+"/api/agent/enroll/", "application/json", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusCreated {
		var problem struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &problem)
		return out, fmt.Errorf("KubeProof answered %s: %s", res.Status, problem.Error)
	}
	return out, json.Unmarshal(data, &out)
}

// attest turns a result into the signed observation KubeProof stores.
func attest(key ed25519.PrivateKey, ch check, r result, at time.Time) (envelope, error) {
	payload := map[string]any{
		"v": 1, "check_id": ch.CheckID, "finding_id": ch.FindingID, "kind": ch.Kind,
		"verdict": r.Verdict, "action": r.Action, "reason": r.Reason,
		"at": at.UTC().Format(time.RFC3339), "agent": map[string]any{"version": version},
	}
	if r.Observed != nil {
		payload["observed"] = r.Observed
	}
	if r.Impact != nil {
		payload["impact"] = map[string]any{"pods": r.Impact.Pods, "safe": r.Impact.Safe, "why": r.Impact.Why}
	}
	if r.Permissions != nil {
		checks := make([]any, 0, len(r.Permissions.Checks))
		for _, c := range r.Permissions.Checks {
			checks = append(checks, map[string]any{"what": c.What, "allowed": c.Allowed})
		}
		payload["permissions"] = map[string]any{"tier": r.Permissions.Tier, "summary": r.Permissions.Summary, "checks": checks}
	}
	return sign(key, attestationType, payload)
}
