package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxKubeconfigSize = 64 * 1024 // same limit as the backend
	minBase64Run      = 48        // shorter runs are rarely a whole token or file
	maxBase64Runs     = 2000      // per file, so a huge blob cannot stall the scan
	eksTokenLifetime  = 15 * time.Minute
)

var (
	jwtPattern    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	eksPattern    = regexp.MustCompile(`k8s-aws-v1\.[A-Za-z0-9_-]{20,}`)
	base64Pattern = regexp.MustCompile(`[A-Za-z0-9+/]{48,}={0,2}`)
	clustersKey   = regexp.MustCompile(`^( *)clusters:\s*(#.*)?$`)
	usersKey      = regexp.MustCompile(`(?m)^users:`)
	topLevelKey   = regexp.MustCompile(`^(apiVersion|kind|clusters|contexts|users|current-context|preferences|extensions):`)
	// The secrets a kubeconfig can hold, in the order the backend reads them, so both
	// sides compute the same fingerprint for the same file.
	secretKeys = []*regexp.Regexp{
		secretKey("token"), secretKey("client-key-data"), secretKey("refresh-token"),
		secretKey("id-token"), secretKey("access-token"), secretKey("password"),
	}
)

func secretKey(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^\s*(?:-\s+)?` + regexp.QuoteMeta(name) + `:\s*["']?([^\s"'#]+)`)
}

// Finding describes a leaked credential without exposing it.
type Finding struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Type        string `json:"type"` // sa_token, eks_token or kubeconfig
	Fingerprint string `json:"fingerprint"`
	Issuer      string `json:"issuer,omitempty"`
	Expired     bool   `json:"expired"`
	Encoding    string `json:"encoding,omitempty"` // "base64" when it was hidden in base64

	secret string // never printed or serialized
}

// fingerprint matches the backend: SHA-256 of the secret itself.
func fingerprint(secret string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(secret)))
}

// readToken decodes the claims without verifying and keeps only Kubernetes tokens.
func readToken(token string) (issuer string, expired, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", false, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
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

// readEKSToken reads when an EKS token was signed. It stops working 15 minutes later.
func readEKSToken(token string, now time.Time) (expired, ok bool) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimPrefix(token, "k8s-aws-v1."), "="))
	if err != nil {
		return false, false
	}
	u, err := url.Parse(string(raw))
	if err != nil || !strings.HasSuffix(u.Hostname(), ".amazonaws.com") {
		return false, false
	}
	signed, err := time.Parse("20060102T150405Z", u.Query().Get("X-Amz-Date"))
	if err != nil {
		return false, false
	}
	return now.After(signed.Add(eksTokenLifetime)), true
}

// secretValue returns the secret a kubeconfig holds, if any. A kubeconfig that only
// runs a command (aws, gcloud) to get its token holds none.
func secretValue(body string) (string, bool) {
	for _, key := range secretKeys {
		if m := key.FindStringSubmatch(body); m != nil {
			return m[1], true
		}
	}
	return "", false
}

type line struct {
	text       string
	start, end int // byte offsets in the file, end excludes the newline
}

func splitLines(text string) []line {
	var lines []line
	for start := 0; start <= len(text); {
		end := strings.IndexByte(text[start:], '\n')
		if end < 0 {
			end = len(text) - start
		}
		lines = append(lines, line{strings.TrimSuffix(text[start:start+end], "\r"), start, start + end})
		start += end + 1
	}
	return lines
}

func indentOf(s string) int { return len(s) - len(strings.TrimLeft(s, " ")) }

func blank(s string) bool {
	t := strings.TrimSpace(s)
	return t == "" || strings.HasPrefix(t, "#")
}

type block struct {
	start, end int // byte range in the file
	line       int // first line, counted from 1
	body       string
	secret     string
	hasSecret  bool
}

// findKubeconfigs finds kubeconfigs, also ones indented inside other YAML such as a
// ConfigMap or Helm values. Each body is dedented so it can be read on its own.
func findKubeconfigs(text string) []block {
	lines := splitLines(text)
	var found []block
	for i := 0; i < len(lines); i++ {
		m := clustersKey.FindStringSubmatch(lines[i].text)
		if m == nil {
			continue
		}
		indent := len(m[1])
		belongs := func(s string) bool {
			if blank(s) {
				return true
			}
			n := indentOf(s)
			if n != indent {
				return n > indent
			}
			rest := s[n:]
			return rest == "-" || strings.HasPrefix(rest, "- ") || topLevelKey.MatchString(rest)
		}
		first, last := i, i
		for first > 0 && belongs(lines[first-1].text) {
			first--
		}
		for last+1 < len(lines) && belongs(lines[last+1].text) {
			last++
		}
		// Start on a kubeconfig key: anything before it belongs to some other key.
		for first < i && (blank(lines[first].text) || !topLevelKey.MatchString(strings.TrimPrefix(lines[first].text, strings.Repeat(" ", indent)))) {
			first++
		}
		for last > i && blank(lines[last].text) {
			last--
		}
		var body strings.Builder
		for _, l := range lines[first : last+1] {
			if len(l.text) >= indent && indentOf(l.text) >= indent {
				body.WriteString(l.text[indent:])
			}
			body.WriteByte('\n')
		}
		i = last
		text := strings.TrimSpace(body.String())
		if len(text) > maxKubeconfigSize || !usersKey.MatchString(text) {
			continue
		}
		secret, ok := secretValue(text)
		found = append(found, block{lines[first].start, lines[last].end, first + 1, text, secret, ok})
	}
	return found
}

type spans [][2]int

func (s spans) covers(start, end int) bool {
	for _, r := range s {
		if start < r[1] && end > r[0] {
			return true
		}
	}
	return false
}

func lineAt(text string, offset int) int { return 1 + strings.Count(text[:offset], "\n") }

// scanText finds credentials in plain text, then once more inside base64 blobs:
// Kubernetes Secrets and CI variables such as KUBE_CONFIG_DATA store them that way.
func scanText(path, text string) []Finding {
	return scanLayer(path, text, true)
}

func scanLayer(path, text string, decodeBase64 bool) []Finding {
	var found []Finding
	seen := map[string]bool{}
	add := func(f Finding) {
		if !seen[f.Fingerprint] {
			seen[f.Fingerprint] = true
			found = append(found, f)
		}
	}
	var taken spans

	for _, b := range findKubeconfigs(text) {
		taken = append(taken, [2]int{b.start, b.end})
		if !b.hasSecret {
			continue // only runs a login command: nothing to leak
		}
		f := Finding{File: path, Line: b.line, Type: "kubeconfig", Fingerprint: fingerprint(b.secret), secret: b.body}
		if issuer, expired, ok := readToken(b.secret); ok {
			f.Issuer, f.Expired = issuer, expired
		} else if expired, ok := readEKSToken(b.secret, time.Now()); ok {
			f.Expired = expired
		}
		add(f)
	}
	for _, at := range jwtPattern.FindAllStringIndex(text, -1) {
		token := text[at[0]:at[1]]
		if taken.covers(at[0], at[1]) {
			continue
		}
		taken = append(taken, [2]int{at[0], at[1]})
		if issuer, expired, ok := readToken(token); ok {
			add(Finding{File: path, Line: lineAt(text, at[0]), Type: "sa_token",
				Fingerprint: fingerprint(token), Issuer: issuer, Expired: expired, secret: token})
		}
	}
	for _, at := range eksPattern.FindAllStringIndex(text, -1) {
		token := text[at[0]:at[1]]
		if taken.covers(at[0], at[1]) {
			continue
		}
		taken = append(taken, [2]int{at[0], at[1]})
		if expired, ok := readEKSToken(token, time.Now()); ok {
			add(Finding{File: path, Line: lineAt(text, at[0]), Type: "eks_token",
				Fingerprint: fingerprint(token), Expired: expired, secret: token})
		}
	}
	if !decodeBase64 {
		return found
	}
	for n, at := range base64Pattern.FindAllStringIndex(text, -1) {
		if n >= maxBase64Runs {
			break
		}
		if taken.covers(at[0], at[1]) {
			continue
		}
		decoded, ok := decodeBase64Text(text[at[0]:at[1]])
		if !ok {
			continue
		}
		for _, f := range scanLayer(path, decoded, false) {
			f.Line, f.Encoding = lineAt(text, at[0]), "base64"
			add(f)
		}
	}
	return found
}

// decodeBase64Text returns the decoded text if the run is base64 of readable text.
func decodeBase64Text(run string) (string, bool) {
	if len(run) < minBase64Run || base64.StdEncoding.DecodedLen(len(run)) > maxKubeconfigSize {
		return "", false
	}
	data, err := base64.StdEncoding.DecodeString(run)
	if err != nil {
		if data, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(run, "=")); err != nil {
			return "", false
		}
	}
	if !utf8.Valid(data) {
		return "", false
	}
	text := string(data)
	if !strings.Contains(text, "eyJ") && !strings.Contains(text, "clusters:") && !strings.Contains(text, "k8s-aws-v1.") {
		return "", false
	}
	return text, true
}
