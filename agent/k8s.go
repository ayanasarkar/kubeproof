package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"
	maxKubeBody       = 8 << 20
)

// kube is the smallest client that does what the agent needs, with no dependencies,
// so anyone can read all of it. Inside a cluster it uses the pod's own service account
// (the token file is read on every request, because Kubernetes rotates it). Outside,
// point it at `kubectl proxy` with -k8s-url http://127.0.0.1:8001.
type kube struct {
	base      string
	client    *http.Client
	tokenFile string
}

func inCluster() (*kube, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("not running inside a cluster: use -k8s-url with kubectl proxy")
	}
	caPEM, err := os.ReadFile(serviceAccountDir + "/ca.crt")
	if err != nil {
		return nil, fmt.Errorf("reading the cluster CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("the cluster CA file holds no certificate")
	}
	return &kube{
		base:      "https://" + net.JoinHostPort(host, port),
		tokenFile: serviceAccountDir + "/token",
		client: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, Proxy: nil}},
	}, nil
}

func viaProxy(raw string) (*kube, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("-k8s-url must be an http(s) URL, such as http://127.0.0.1:8001 from kubectl proxy")
	}
	return &kube{base: strings.TrimRight(raw, "/"), client: &http.Client{Timeout: 15 * time.Second}}, nil
}

// kubeError is an answer from the API server that was not what we asked for.
type kubeError struct {
	status int
	path   string
	method string
}

func (e *kubeError) Error() string {
	switch e.status {
	case http.StatusForbidden:
		verb := map[string]string{http.MethodDelete: "delete", http.MethodPost: "create"}[e.method]
		if verb == "" {
			verb = "read"
		}
		hint := "check its RBAC"
		if verb == "delete" {
			hint = "kills need deploy/agent/kill-addon.yaml"
		}
		return fmt.Sprintf("the agent is not allowed to %s %s (HTTP 403): %s", verb, e.path, hint)
	case http.StatusUnauthorized:
		return "the API server did not accept the agent's own token (HTTP 401)"
	}
	return fmt.Sprintf("the API server answered HTTP %d for %s", e.status, e.path)
}

func (k *kube) do(method, path string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, k.base+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if k.tokenFile != "" {
		token, err := os.ReadFile(k.tokenFile)
		if err != nil {
			return 0, fmt.Errorf("reading the agent's token: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	}
	res, err := k.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxKubeBody))
	if err != nil {
		return res.StatusCode, err
	}
	if res.StatusCode == http.StatusNotFound {
		return res.StatusCode, nil
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return res.StatusCode, &kubeError{res.StatusCode, path, method}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return res.StatusCode, fmt.Errorf("reading %s: %w", path, err)
		}
	}
	return res.StatusCode, nil
}

// get returns found=false for 404, and an error for anything else that is not 2xx.
func (k *kube) get(path string, out any) (found bool, err error) {
	status, err := k.do(http.MethodGet, path, nil, out)
	return status != http.StatusNotFound && err == nil, err
}

// deleteExactly deletes an object only if it still has this UID, so the agent can never
// delete a newer object that happens to have the same name.
func (k *kube) deleteExactly(path, uid string) error {
	options := map[string]any{"kind": "DeleteOptions", "apiVersion": "v1", "preconditions": map[string]string{"uid": uid}}
	_, err := k.do(http.MethodDelete, path, options, nil)
	return err
}

var (
	dnsName     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	bootstrapID = regexp.MustCompile(`^[a-z0-9]{6}$`)
)

// name checks a name from the server before it goes into a URL path.
func name(s string) (string, error) {
	if !dnsName.MatchString(s) {
		return "", fmt.Errorf("%q is not a valid Kubernetes name", s)
	}
	return url.PathEscape(s), nil
}

type meta struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace"`
	UID             string            `json:"uid"`
	Labels          map[string]string `json:"labels"`
	OwnerReferences []struct {
		Kind       string `json:"kind"`
		Name       string `json:"name"`
		Controller *bool  `json:"controller"`
	} `json:"ownerReferences"`
}

type object struct {
	Metadata meta              `json:"metadata"`
	Data     map[string][]byte `json:"data"` // Secrets: encoding/json decodes the base64 for us
}

type secretRef struct {
	Name string `json:"name"`
}

type pod struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Volumes []struct {
			Secret *struct {
				SecretName string `json:"secretName"`
			} `json:"secret"`
			Projected *struct {
				Sources []struct {
					Secret *secretRef `json:"secret"`
				} `json:"sources"`
			} `json:"projected"`
		} `json:"volumes"`
		Containers     []container `json:"containers"`
		InitContainers []container `json:"initContainers"`
	} `json:"spec"`
}

type container struct {
	Env []struct {
		ValueFrom *struct {
			SecretKeyRef *secretRef `json:"secretKeyRef"`
		} `json:"valueFrom"`
	} `json:"env"`
	EnvFrom []struct {
		SecretRef *secretRef `json:"secretRef"`
	} `json:"envFrom"`
}

// uses reports whether the pod reads the named Secret in any way.
func (p pod) uses(secret string) bool {
	for _, v := range p.Spec.Volumes {
		if v.Secret != nil && v.Secret.SecretName == secret {
			return true
		}
		if v.Projected != nil {
			for _, s := range v.Projected.Sources {
				if s.Secret != nil && s.Secret.Name == secret {
					return true
				}
			}
		}
	}
	for _, c := range append(p.Spec.Containers, p.Spec.InitContainers...) {
		for _, e := range c.Env {
			if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil && e.ValueFrom.SecretKeyRef.Name == secret {
				return true
			}
		}
		for _, e := range c.EnvFrom {
			if e.SecretRef != nil && e.SecretRef.Name == secret {
				return true
			}
		}
	}
	return false
}

// managed reports whether a controller will start a replacement when the pod is deleted.
func (p pod) managed() (bool, string) {
	for _, o := range p.Metadata.OwnerReferences {
		if o.Controller != nil && *o.Controller {
			switch o.Kind {
			case "ReplicaSet", "StatefulSet", "DaemonSet", "Job", "ReplicationController":
				return true, o.Kind + " " + o.Name
			}
		}
	}
	return false, ""
}
