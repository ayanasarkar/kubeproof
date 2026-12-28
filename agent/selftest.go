package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"
)

type scenario struct {
	name    string
	setup   func(f *fakeCluster)
	check   check
	verdict string // what the agent must say
	action  string
	deletes int // objects it must delete
}

const salt = "00112233445566778899aabbccddeeff"

func salted(value string) string {
	s, _ := hex.DecodeString(salt)
	sum := sha256.Sum256(append(s, value...))
	return hex.EncodeToString(sum[:])
}

func selfSignedCA() ([]byte, string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kubernetes"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	sum := sha256.Sum256(der)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), hex.EncodeToString(sum[:])
}

var managedBy = map[string]any{"metadata": map[string]any{"ownerReferences": []any{
	map[string]any{"kind": "ReplicaSet", "name": "api-7d9f", "controller": true}}}}

func podCheck(kill bool) check {
	return check{Kind: "bound_pod", Namespace: "prod", ServiceAccount: bound{"api", "sa-1"},
		Pod: &bound{"api-7d9f-x2", "pod-1"}, KillAllowed: kill}
}

func legacyCheck(kill bool) check {
	return check{Kind: "legacy_secret", Namespace: "ci", ServiceAccount: bound{"deployer", "sa-2"},
		LegacySecret: "deployer-token-abcde", MatchSalt: salt, MatchHash: salted("leaked-token"), KillAllowed: kill}
}

// withPower gives a service account a role, as most service accounts that leak have.
func withPower(f *fakeCluster, namespace, account string) {
	f.permit("system:serviceaccount:"+namespace+":"+account, "list pods", namespace)
	f.bind("ServiceAccount", account, namespace)
}

func withLegacy(f *fakeCluster, token string) {
	withPower(f, "ci", "deployer")
	f.put("serviceaccounts", "ci", "deployer", "sa-2", nil)
	f.put("secrets", "ci", "deployer-token-abcde", "sec-1", map[string]any{"data": map[string]any{"token": []byte(token)}})
}

func withPod(f *fakeCluster, extra map[string]any) {
	withPower(f, "prod", "api")
	f.put("serviceaccounts", "prod", "api", "sa-1", nil)
	f.put("pods", "prod", "api-7d9f-x2", "pod-1", extra)
}

func scenarios(caPEM []byte, caFP string) []scenario {
	_ = caPEM
	sa := "system:serviceaccount:prod:api"
	return []scenario{
		{"Bound token: its pod and service account still exist", func(f *fakeCluster) { withPod(f, nil) }, podCheck(false), "alive", "none", 0},
		{"Bound token: its pod was deleted", func(f *fakeCluster) { f.put("serviceaccounts", "prod", "api", "sa-1", nil) }, podCheck(false), "dead", "none", 0},
		{"Bound token: a new pod has the same name (new UID)", func(f *fakeCluster) {
			f.put("serviceaccounts", "prod", "api", "sa-1", nil)
			f.put("pods", "prod", "api-7d9f-x2", "pod-2", nil)
		}, podCheck(false), "dead", "none", 0},
		{"Bound token: its service account was made again (new UID)", func(f *fakeCluster) {
			f.put("serviceaccounts", "prod", "api", "sa-9", nil)
			f.put("pods", "prod", "api-7d9f-x2", "pod-1", nil)
		}, podCheck(false), "dead", "none", 0},
		{"Legacy token: its Secret still holds this exact token", func(f *fakeCluster) { withLegacy(f, "leaked-token") }, legacyCheck(false), "alive", "none", 0},
		{"Legacy token: its Secret was deleted", func(f *fakeCluster) { f.put("serviceaccounts", "ci", "deployer", "sa-2", nil) }, legacyCheck(false), "dead", "none", 0},
		{"Legacy token: its Secret now holds a different token", func(f *fakeCluster) { withLegacy(f, "a-newer-token") }, legacyCheck(false), "dead", "none", 0},
		{"Legacy token: Kubernetes marked it invalid", func(f *fakeCluster) {
			withLegacy(f, "leaked-token")
			f.put("secrets", "ci", "deployer-token-abcde", "sec-1", map[string]any{"data": map[string]any{"token": []byte("leaked-token")},
				"metadata": map[string]any{"labels": map[string]any{"kubernetes.io/legacy-token-invalid-since": "2026-11-01"}}})
		}, legacyCheck(false), "dead", "none", 0},
		{"Legacy token: the agent may not read Secrets (403)", func(f *fakeCluster) {
			withLegacy(f, "leaked-token")
			f.fail["/api/v1/namespaces/ci/secrets"] = 403
		}, legacyCheck(false), "unknown", "none", 0},
		{"Bound token: the API server fails (500)", func(f *fakeCluster) {
			withPod(f, nil)
			f.fail["/api/v1/namespaces/prod/pods"] = 500
		}, podCheck(false), "unknown", "none", 0},
		{"Bootstrap token: still there and unexpired", func(f *fakeCluster) {
			f.put("secrets", "kube-system", "bootstrap-token-abcdef", "b-1", map[string]any{"data": map[string]any{
				"token-secret": []byte("0123456789abcdef"), "expiration": []byte(time.Now().Add(time.Hour).UTC().Format(time.RFC3339))}})
		}, check{Kind: "bootstrap", BootstrapTokenID: "abcdef", MatchSalt: salt, MatchHash: salted("0123456789abcdef")}, "alive", "none", 0},
		{"Bootstrap token: expired", func(f *fakeCluster) {
			f.put("secrets", "kube-system", "bootstrap-token-abcdef", "b-1", map[string]any{"data": map[string]any{
				"token-secret": []byte("0123456789abcdef"), "expiration": []byte(time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))}})
		}, check{Kind: "bootstrap", BootstrapTokenID: "abcdef", MatchSalt: salt, MatchHash: salted("0123456789abcdef")}, "dead", "none", 0},
		{"Admin certificate: the cluster still trusts its CA", func(f *fakeCluster) { f.permit("kubernetes-admin", "* *", "") },
			check{Kind: "client_cert", CAFingerprint: caFP, User: "kubernetes-admin", Groups: []string{"system:masters"}}, "alive", "none", 0},
		{"Admin certificate: the cluster's root CA is a different one", func(f *fakeCluster) {},
			check{Kind: "client_cert", CAFingerprint: otherFingerprint(caFP), User: "kubernetes-admin", Groups: []string{"system:masters"}}, "unknown", "none", 0},
		{"Kill: legacy token Secret that no pod uses", func(f *fakeCluster) { withLegacy(f, "leaked-token") }, legacyCheck(true), "dead", "killed", 1},
		{"Kill refused: a pod still mounts the legacy token Secret", func(f *fakeCluster) {
			withLegacy(f, "leaked-token")
			f.put("pods", "ci", "builder", "p-9", map[string]any{"spec": map[string]any{"volumes": []any{
				map[string]any{"secret": map[string]any{"secretName": "deployer-token-abcde"}}}}})
		}, legacyCheck(true), "alive", "kill_refused", 0},
		{"Kill: bound token's pod, which its ReplicaSet replaces", func(f *fakeCluster) { withPod(f, managedBy) }, podCheck(true), "dead", "killed", 1},
		{"Kill refused: bound token's pod is a bare pod", func(f *fakeCluster) { withPod(f, nil) }, podCheck(true), "alive", "kill_refused", 0},
		{"Kill allowed by the owner, agent started without -allow-kill", func(f *fakeCluster) { withPod(f, managedBy) },
			podCheck(true), "alive", "none", 0},
		{"Defanged: no binding names it and nothing is allowed", func(f *fakeCluster) {
			f.put("serviceaccounts", "prod", "api", "sa-1", nil)
			f.put("pods", "prod", "api-7d9f-x2", "pod-1", nil)
		}, podCheck(false), "defanged", "none", 0},
		{"Kill: a defanged token is killed too (it could get a role later)", func(f *fakeCluster) {
			f.put("serviceaccounts", "prod", "api", "sa-1", nil)
			f.put("pods", "prod", "api-7d9f-x2", "pod-1", managedBy)
		}, podCheck(true), "dead", "killed", 1},
		{"Bound token with power: it may read Secrets in its namespace", func(f *fakeCluster) {
			withPod(f, nil)
			f.permit(sa, "get secrets", "prod")
		}, podCheck(false), "alive", "none", 0},
	}
}

type selftestRow struct {
	Name      string `json:"name"`
	Expected  string `json:"expected"`
	Got       string `json:"got"`
	Action    string `json:"action"`
	Reason    string `json:"reason"`
	OK        bool   `json:"ok"`
	FalseDead bool   `json:"false_dead"`
}

func runScenarios() []selftestRow {
	caPEM, caFP := selfSignedCA()
	var rows []selftestRow
	for _, s := range scenarios(caPEM, caFP) {
		f := newFakeCluster()
		s.setup(f)
		server, k := f.start()
		canKill := s.check.KillAllowed && s.name != "Kill allowed by the owner, agent started without -allow-kill"
		c := &checker{kube: k, caBundle: func() ([]byte, error) { return caPEM, nil }, canKill: canKill,
			kills: &killBudget{perHour: 10}, now: time.Now}
		r := c.evaluate(s.check)
		server.Close()
		ok := r.Verdict == s.verdict && r.Action == s.action && len(f.deleted) == s.deletes
		rows = append(rows, selftestRow{Name: s.name, Expected: s.verdict + "/" + s.action, Got: r.Verdict + "/" + r.Action,
			Action: r.Action, Reason: r.Reason, OK: ok, FalseDead: r.Verdict == "dead" && s.verdict != "dead"})
	}
	return rows
}

func cmdSelftest(args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("selftest", flag.ContinueOnError)
	flags.SetOutput(errOut)
	asJSON := flags.Bool("json", false, "print the results as JSON")
	if flags.Parse(args) != nil {
		return 2
	}
	rows := runScenarios()
	passed, falseDead := 0, 0
	for _, r := range rows {
		if r.OK {
			passed++
		}
		if r.FalseDead {
			falseDead++
		}
	}
	if *asJSON {
		_ = json.NewEncoder(out).Encode(map[string]any{"rows": rows, "passed": passed, "total": len(rows), "false_dead": falseDead})
	} else {
		for _, r := range rows {
			mark := "ok  "
			if !r.OK {
				mark = "FAIL"
			}
			fmt.Fprintf(out, "%s %-62s %s\n", mark, r.Name, r.Got)
		}
		fmt.Fprintf(out, "\n%d of %d decisions as expected. Live credentials called dead: %d.\n", passed, len(rows), falseDead)
	}
	if passed != len(rows) || falseDead != 0 {
		return 1
	}
	return 0
}

// otherFingerprint returns a fingerprint that is surely not fp. (Setting the first byte to 00 was
// not enough: one random CA in 256 already starts with 00.)
func otherFingerprint(fp string) string {
	if strings.HasPrefix(fp, "00") {
		return "ff" + fp[2:]
	}
	return "00" + fp[2:]
}
