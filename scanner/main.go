// kubeproof-scan finds leaked Kubernetes credentials in a folder.
//
// It finds service account tokens, EKS tokens and kubeconfigs that hold a secret,
// also when they are indented inside other YAML or hidden in base64 (Kubernetes
// Secrets, KUBE_CONFIG_DATA). It never prints a secret, and with -send it only
// sends them to a KubeProof backend on this computer.
//
// Exit codes: 0 nothing found, 1 credentials found, 2 an error. That makes it a
// CI check: `kubeproof-scan -json .` fails the build when it finds something.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type analysis struct {
	Signature string `json:"signature"`
	CAMatch   string `json:"ca_match"`
	Status    string `json:"status"`
	Risk      string `json:"risk"`
	Owners    []struct {
		Name       string `json:"name"`
		Confidence string `json:"confidence"`
	} `json:"owners"`
}

// checkAPI only allows a backend on this computer, so secrets cannot leave it.
func checkAPI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("-api must be an http or https URL")
	}
	if u.User != nil {
		return errors.New("-api must not contain a user name or password")
	}
	if ip := net.ParseIP(u.Hostname()); u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return errors.New("-api must point to this computer (localhost)")
	}
	return nil
}

var client = &http.Client{
	Timeout:   30 * time.Second,
	Transport: &http.Transport{Proxy: nil},
	// Never follow a redirect with a credential in the request.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func send(api, secret, source string) (*analysis, error) {
	body, err := json.Marshal(map[string]string{"credential": secret, "source": source})
	if err != nil {
		return nil, err
	}
	res, err := client.Post(strings.TrimRight(api, "/")+"/analyze/", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("backend answered %s", res.Status)
	}
	var result analysis
	return &result, json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&result)
}

func sourceOf(prefix string, f Finding) string {
	source := fmt.Sprintf("%s%s:%d", prefix, f.File, f.Line)
	if f.Encoding != "" {
		source += " (" + f.Encoding + ")"
	}
	return source
}

// run returns 0 when clean, 1 when credentials were found and 2 on errors.
func run(args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("kubeproof-scan", flag.ContinueOnError)
	flags.SetOutput(errOut)
	doSend := flags.Bool("send", false, "send each credential to the local backend for proof")
	api := flags.String("api", "http://127.0.0.1:8000/api", "local backend URL")
	asJSON := flags.Bool("json", false, "print findings as JSON (scan only)")
	prefix := flags.String("source-prefix", "", "put this before each file path in reports, e.g. github.com/org/repo@commit/")
	ignoreName := flags.String("ignore-file", ".kubeproofignore", "file in the folder listing paths to skip (empty: none)")
	if flags.Parse(args) != nil || flags.NArg() != 1 || (*asJSON && *doSend) {
		fmt.Fprintln(errOut, "usage: kubeproof-scan [-send | -json] [-api URL] [-source-prefix TEXT] [-ignore-file NAME] <folder>")
		return 2
	}
	if *doSend {
		if err := checkAPI(*api); err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
	}
	found, skipped, err := scanDir(flags.Arg(0), *ignoreName)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}

	code := 0
	if len(found) > 0 {
		code = 1
	}
	if *asJSON {
		if found == nil {
			found = []Finding{}
		}
		if err := json.NewEncoder(out).Encode(found); err != nil {
			return 2
		}
		return code
	}
	for _, f := range found {
		fmt.Fprintf(out, "%s:%d\n  type         %s\n  fingerprint  %s\n", clean(f.File), f.Line, f.Type, f.Fingerprint[:12])
		if f.Encoding != "" {
			fmt.Fprintf(out, "  hidden in    %s\n", f.Encoding)
		}
		if f.Issuer != "" {
			fmt.Fprintf(out, "  issuer       %s\n", clean(f.Issuer))
		}
		if f.Type != "kubeconfig" || f.Issuer != "" || f.Expired {
			fmt.Fprintf(out, "  expired      %t\n", f.Expired)
		}
		if !*doSend {
			continue
		}
		result, err := send(*api, f.secret, sourceOf(*prefix, f))
		if err != nil {
			fmt.Fprintf(out, "  proof        failed: %v\n", err)
			code = 2
			continue
		}
		fmt.Fprintf(out, "  signature    %s\n  ca match     %s\n  status       %s\n  risk         %s\n",
			clean(result.Signature), clean(result.CAMatch), clean(result.Status), clean(result.Risk))
		for _, owner := range result.Owners {
			fmt.Fprintf(out, "  owner guess  %s (%s)\n", clean(owner.Name), clean(owner.Confidence))
		}
	}
	fmt.Fprintf(out, "\n%d credential(s) found, %d file(s) not checked\n", len(found), skipped)
	return code
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
