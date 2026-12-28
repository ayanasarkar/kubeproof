package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// DSSE (Dead Simple Signing Envelope), the format in-toto and Sigstore use.
// The signature covers the payload type and the exact payload bytes:
//
//	PAE(type, body) = "DSSEv1" SP len(type) SP type SP len(body) SP body
const (
	attestationType = "application/vnd.kubeproof.attestation+json"
	certificateType = "application/vnd.kubeproof.certificate+json"
)

type signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []signature `json:"signatures"`
}

func pae(payloadType string, body []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(body), body))
}

// keyID is the first 16 bytes of the public key's SHA-256, in hex, as the server computes it.
func keyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

// canonical writes JSON with sorted keys and no HTML escaping, like the server's json.dumps.
func canonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func sign(key ed25519.PrivateKey, payloadType string, payload map[string]any) (envelope, error) {
	body, err := canonical(payload)
	if err != nil {
		return envelope{}, err
	}
	return envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(body),
		Signatures: []signature{{
			KeyID: keyID(key.Public().(ed25519.PublicKey)),
			Sig:   base64.StdEncoding.EncodeToString(ed25519.Sign(key, pae(payloadType, body))),
		}},
	}, nil
}

// open checks the envelope's signature and returns the payload bytes.
func open(env envelope, pub ed25519.PublicKey, payloadType string) ([]byte, error) {
	if env.PayloadType != payloadType {
		return nil, fmt.Errorf("the envelope's type is %q, not %q", env.PayloadType, payloadType)
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, errors.New("the payload is not base64")
	}
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err == nil && ed25519.Verify(pub, pae(payloadType, body), sig) {
			return body, nil
		}
	}
	return nil, errors.New("no signature on the envelope matches the key")
}
