package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func fakeToken(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(claims)) + "." + enc([]byte("sig"))
}

var kubeToken = fakeToken(`{"iss":"demo","sub":"system:serviceaccount:default:demo","exp":1}`)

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
	found, _, err := scanDir(dir)
	if err != nil || len(found) != 1 || !found[0].Expired {
		t.Fatal(found, err)
	}
}

func TestOnlyLocalBackend(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:8000/api", "http://localhost:8000/api", "http://[::1]:8000/api"} {
		if err := checkAPI(ok); err != nil {
			t.Error(ok, err)
		}
	}
	for _, bad := range []string{"https://evil.example/api", "http://localhost.evil.example", "http://127.0.0.1@evil.example", "ftp://localhost"} {
		if checkAPI(bad) == nil {
			t.Error("allowed", bad)
		}
	}
}
