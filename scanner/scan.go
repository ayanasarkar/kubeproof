package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
)

const (
	maxFileSize       = 1 << 20   // 1 MB
	maxKubeconfigSize = 64 * 1024 // same limit as the backend
)

var (
	jwtPattern    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	clustersLine  = regexp.MustCompile(`(?m)^clusters:`)
	usersLine     = regexp.MustCompile(`(?m)^users:`)
	secretInUsers = regexp.MustCompile(`(?m)^\s*(token|client-key-data):\s*\S`)
	skipDirs      = map[string]bool{".git": true, "node_modules": true, "venv": true, ".venv": true, "__pycache__": true}
)

// Finding describes a leaked credential without exposing it.
type Finding struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Issuer      string `json:"issuer,omitempty"`
	Expired     bool   `json:"expired"`

	secret string // never printed or serialized
}

func fingerprint(secret string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(secret)))
}

// readToken decodes the claims without verifying and keeps only Kubernetes tokens.
func readToken(token string) (issuer string, expired, ok bool) {
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		return "", false, false
	}
	var claims map[string]any
	if json.Unmarshal(payload, &claims) != nil {
		return "", false, false
	}
	issuer, _ = claims["iss"].(string)
	subject, _ := claims["sub"].(string)
	_, hasKube := claims["kubernetes.io"]
	if !hasKube && issuer != "kubernetes/serviceaccount" && !strings.HasPrefix(subject, "system:serviceaccount:") {
		return "", false, false
	}
	if exp, isNumber := claims["exp"].(float64); isNumber {
		expired = time.Unix(int64(exp), 0).Before(time.Now())
	}
	return issuer, expired, true
}

// decode handles UTF-16, which Windows PowerShell 5.1 writes by default.
func decode(data []byte) (string, bool) {
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		units := make([]uint16, (len(data)-2)/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(data[2+2*i:])
		}
		return string(utf16.Decode(units)), true
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return "", false // binary file
	}
	return strings.TrimPrefix(string(data), "\ufeff"), true
}

func scanText(path, text string) []Finding {
	if len(text) <= maxKubeconfigSize && clustersLine.MatchString(text) &&
		usersLine.MatchString(text) && secretInUsers.MatchString(text) {
		secret := strings.TrimSpace(text)
		return []Finding{{File: path, Line: 1, Type: "kubeconfig", Fingerprint: fingerprint(secret), secret: secret}}
	}
	var found []Finding
	seen := map[string]bool{}
	for _, at := range jwtPattern.FindAllStringIndex(text, -1) {
		token := text[at[0]:at[1]]
		issuer, expired, ok := readToken(token)
		if !ok || seen[token] {
			continue
		}
		seen[token] = true
		found = append(found, Finding{
			File: path, Line: 1 + strings.Count(text[:at[0]], "\n"), Type: "sa_token",
			Fingerprint: fingerprint(token), Issuer: issuer, Expired: expired, secret: token,
		})
	}
	return found
}

// scanDir returns the findings and the number of files it could not check.
func scanDir(root string) (found []Finding, skipped int, err error) {
	if _, err := os.Stat(root); err != nil {
		return nil, 0, err
	}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			skipped++
			return nil
		}
		if entry.IsDir() {
			if path != root && skipDirs[entry.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
			skipped++
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			skipped++
			return nil
		}
		if text, ok := decode(data); ok {
			found = append(found, scanText(path, text)...)
		}
		return nil
	})
	return found, skipped, err
}

// clean stops untrusted text from sending control codes to the terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}
