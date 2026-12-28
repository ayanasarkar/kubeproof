package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
)

// demo-cluster serves a simulated Kubernetes API on this computer, made to match one leaked
// token: its service account, and the pod or Secret the token is bound to. With it, the
// whole loop (find, prove, check, kill, certificate) runs on a laptop with no cluster.
// It is for demos and development only, and listens on loopback only.
func cmdDemoCluster(args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("demo-cluster", flag.ContinueOnError)
	flags.SetOutput(errOut)
	listen := flags.String("listen", "127.0.0.1:8001", "address to serve on (loopback only)")
	tokenFile := flags.String("token-file", "", "the leaked token to build the cluster around")
	bare := flags.Bool("bare-pod", false, "make the token's pod a bare pod (no controller), so a kill is refused")
	if flags.Parse(args) != nil || *tokenFile == "" {
		fmt.Fprintln(errOut, "usage: kubeproof-agent demo-cluster -token-file leaked.txt [-listen 127.0.0.1:8001] [-bare-pod]")
		return 2
	}
	host, _, err := net.SplitHostPort(*listen)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		fmt.Fprintln(errOut, "-listen must be a loopback address, such as 127.0.0.1:8001")
		return 2
	}
	data, err := os.ReadFile(*tokenFile)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	f, summary, err := clusterFor(strings.TrimSpace(string(data)), *bare)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	fmt.Fprintf(out, "Simulated cluster on http://%s with %s.\n", *listen, summary)
	fmt.Fprintf(out, "Run the agent with: kubeproof-agent run -config agent.json -k8s-url http://%s -allow-kill\n", *listen)
	if err := http.ListenAndServe(*listen, f); err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	return 0
}

type tokenClaims struct {
	Sub  string `json:"sub"`
	Kube *struct {
		Namespace      string `json:"namespace"`
		Pod            *bound `json:"pod"`
		Secret         *bound `json:"secret"`
		ServiceAccount bound  `json:"serviceaccount"`
	} `json:"kubernetes.io"`
	LegacyNamespace string `json:"kubernetes.io/serviceaccount/namespace"`
	LegacySecret    string `json:"kubernetes.io/serviceaccount/secret.name"`
	LegacyName      string `json:"kubernetes.io/serviceaccount/service-account.name"`
	LegacyUID       string `json:"kubernetes.io/serviceaccount/service-account.uid"`
}

func clusterFor(token string, bare bool) (*fakeCluster, string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, "", errors.New("the file does not hold a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, "", errors.New("the token's claims are not base64")
	}
	var c tokenClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, "", errors.New("the token's claims are not JSON")
	}
	f := newFakeCluster()
	switch {
	case c.Kube != nil:
		ns, sa := c.Kube.Namespace, c.Kube.ServiceAccount
		f.put("serviceaccounts", ns, sa.Name, sa.UID, nil)
		withPower(f, ns, sa.Name)
		summary := "the service account " + ns + "/" + sa.Name
		if c.Kube.Pod != nil {
			var extra map[string]any
			if !bare {
				owner := c.Kube.Pod.Name
				if i := strings.LastIndex(owner, "-"); i > 0 {
					owner = owner[:i]
				}
				extra = map[string]any{"metadata": map[string]any{"ownerReferences": []any{
					map[string]any{"kind": "ReplicaSet", "name": owner, "controller": true}}}}
			}
			f.put("pods", ns, c.Kube.Pod.Name, c.Kube.Pod.UID, extra)
			summary += " and its pod " + c.Kube.Pod.Name
		}
		if c.Kube.Secret != nil {
			f.put("secrets", ns, c.Kube.Secret.Name, c.Kube.Secret.UID, nil)
			summary += " and the Secret " + c.Kube.Secret.Name
		}
		return f, summary, nil
	case c.LegacySecret != "":
		f.put("serviceaccounts", c.LegacyNamespace, c.LegacyName, c.LegacyUID, nil)
		withPower(f, c.LegacyNamespace, c.LegacyName)
		f.put("secrets", c.LegacyNamespace, c.LegacySecret, "demo-secret-uid", map[string]any{
			"type": "kubernetes.io/service-account-token", "data": map[string]any{"token": []byte(token)}})
		return f, "the legacy token Secret " + c.LegacyNamespace + "/" + c.LegacySecret, nil
	}
	return nil, "", errors.New("the token is not bound to anything the demo cluster can simulate")
}
