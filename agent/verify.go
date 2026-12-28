package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// certificateFile is what GET /api/certificates/<id>/ returns; a bare envelope works too.
type certificateFile struct {
	Envelope      *envelope  `json:"envelope"`
	ServerKey     *serverKey `json:"server_key"`
	RevokedAt     *string    `json:"revoked_at"`
	RevokedReason string     `json:"revoked_reason"`
}

type statementFile struct {
	Type    string `json:"_type"`
	Subject struct {
		Fingerprint    string `json:"fingerprint"`
		CredentialType string `json:"credential_type"`
	} `json:"subject"`
	Verdict  string   `json:"verdict"`
	ProvenBy string   `json:"proven_by"`
	Reasons  []string `json:"reasons"`
	Evidence struct {
		Agent *struct {
			KeyID     string `json:"key_id"`
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
		} `json:"agent"`
		Attestation *envelope `json:"attestation"`
	} `json:"evidence"`
	DeadAt     *string `json:"dead_at"`
	TimeToDead *int    `json:"time_to_dead_seconds"`
	LoggedIn   bool    `json:"logged_in_with_the_credential"`
	SignedBy   string  `json:"signed_by"`
	Ledger     struct {
		Seq       int    `json:"seq"`
		EntryHash string `json:"entry_hash"`
	} `json:"ledger"`
}

func publicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("not a base64 Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

func fetchServerKey(server string) (string, error) {
	if err := checkServer(server); err != nil {
		return "", err
	}
	res, err := apiClient.Get(strings.TrimRight(server, "/") + "/api/keys/")
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s/api/keys/ answered %s", server, res.Status)
	}
	var keys struct {
		Keys []serverKey `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&keys); err != nil || len(keys.Keys) == 0 {
		return "", errors.New("the server published no key")
	}
	return keys.Keys[0].PublicKey, nil
}

func cmdVerify(args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	flags.SetOutput(errOut)
	keyFlag := flags.String("key", "", "the server's public key (base64), from GET /api/keys/")
	server := flags.String("server", "", "fetch the server's public key from this KubeProof")
	if flags.Parse(args) != nil || flags.NArg() != 1 {
		fmt.Fprintln(errOut, "usage: kubeproof-agent verify [-key BASE64 | -server URL] certificate.json")
		return 2
	}
	data, err := os.ReadFile(flags.Arg(0))
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	var file certificateFile
	if err := json.Unmarshal(data, &file); err != nil || file.Envelope == nil {
		var bare envelope
		if json.Unmarshal(data, &bare) != nil || bare.Payload == "" {
			fmt.Fprintln(errOut, "not a KubeProof death certificate")
			return 2
		}
		file.Envelope = &bare
	}
	trusted, source := *keyFlag, "the key you gave"
	if trusted == "" && *server != "" {
		if trusted, err = fetchServerKey(*server); err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		source = *server + "/api/keys/"
	}
	if trusted == "" && file.ServerKey != nil {
		trusted, source = file.ServerKey.PublicKey, "the key inside the file (pass -server or -key to check it against the server itself)"
	}
	pub, err := publicKey(trusted)
	if err != nil {
		fmt.Fprintln(errOut, "no server key to check against:", err)
		return 2
	}
	body, err := open(*file.Envelope, pub, certificateType)
	if err != nil {
		fmt.Fprintln(out, "INVALID:", err)
		return 1
	}
	var s statementFile
	if err := json.Unmarshal(body, &s); err != nil || s.Type != "urn:kubeproof:death-certificate:v1" {
		fmt.Fprintln(out, "INVALID: the signed statement is not a death certificate")
		return 1
	}
	fmt.Fprintf(out, "Signature: valid, checked with %s\n", source)
	fmt.Fprintf(out, "Verdict:   %s (proven by %s)\n", s.Verdict, s.ProvenBy)
	fmt.Fprintf(out, "Subject:   %s, fingerprint %s\n", s.Subject.CredentialType, s.Subject.Fingerprint)
	for _, r := range s.Reasons {
		fmt.Fprintf(out, "Why:       %s\n", clean(r))
	}
	if s.DeadAt != nil {
		fmt.Fprintf(out, "Dead at:   %s\n", *s.DeadAt)
	}
	if s.TimeToDead != nil {
		fmt.Fprintf(out, "Lived:     %s after it was found\n", (timeSeconds(*s.TimeToDead)))
	}
	fmt.Fprintf(out, "Ledger:    entry %d, hash %s\n", s.Ledger.Seq, s.Ledger.EntryHash)
	fmt.Fprintf(out, "Logged in with the credential: %t\n", s.LoggedIn)
	if s.Evidence.Attestation != nil && s.Evidence.Agent != nil {
		agentKey, err := publicKey(s.Evidence.Agent.PublicKey)
		if err != nil {
			fmt.Fprintln(out, "INVALID: the agent's key in the certificate is not valid")
			return 1
		}
		observation, err := open(*s.Evidence.Attestation, agentKey, attestationType)
		if err != nil {
			fmt.Fprintln(out, "INVALID: the agent's observation inside does not match its key:", err)
			return 1
		}
		var o struct {
			Verdict string `json:"verdict"`
			Reason  string `json:"reason"`
			At      string `json:"at"`
		}
		_ = json.Unmarshal(observation, &o)
		fmt.Fprintf(out, "Agent:     %s (key %s) signed at %s: %s, %s\n", clean(s.Evidence.Agent.Name),
			s.Evidence.Agent.KeyID, clean(o.At), clean(o.Verdict), clean(o.Reason))
	}
	if file.RevokedAt != nil {
		fmt.Fprintf(out, "WITHDRAWN on %s: %s\n", *file.RevokedAt, clean(file.RevokedReason))
		return 1
	}
	return 0
}

func timeSeconds(n int) string {
	switch {
	case n == 1:
		return "1 second"
	case n < 120:
		return fmt.Sprintf("%d seconds", n)
	case n < 7200:
		return fmt.Sprintf("%d minutes", n/60)
	case n < 172800:
		return fmt.Sprintf("%d hours", n/3600)
	}
	return fmt.Sprintf("%d days", n/86400)
}

// clean stops text from a file sending control codes to the terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return '?'
		}
		return r
	}, s)
}
