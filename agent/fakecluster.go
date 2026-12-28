package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

// fakeCluster is a tiny in-memory Kubernetes API: just the calls the agent makes. It backs
// the tests and `kubeproof-agent selftest`, so every decision can be shown without a cluster.
type fakeCluster struct {
	mu       sync.Mutex
	objects  map[string]map[string]any // "/api/v1/namespaces/ns/pods/name" -> object
	allow    map[string]map[string]bool
	fail     map[string]int // path prefix -> status to answer
	bindings []map[string]any
	deleted  []string
	calls    []string
}

func newFakeCluster() *fakeCluster {
	return &fakeCluster{objects: map[string]map[string]any{}, allow: map[string]map[string]bool{}, fail: map[string]int{}}
}

func objectPath(kind, namespace, name string) string {
	if kind == "nodes" {
		return "/api/v1/nodes/" + name
	}
	return "/api/v1/namespaces/" + namespace + "/" + kind + "/" + name
}

func (f *fakeCluster) put(kind, namespace, name, uid string, extra map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	obj := map[string]any{"metadata": map[string]any{"name": name, "namespace": namespace, "uid": uid}}
	for k, v := range extra {
		if k == "metadata" {
			for mk, mv := range v.(map[string]any) {
				obj["metadata"].(map[string]any)[mk] = mv
			}
			continue
		}
		obj[k] = v
	}
	f.objects[objectPath(kind, namespace, name)] = obj
}

// permit lets user do verb on resource ("get secrets", "create pods/exec"), in namespace ("" = cluster-wide).
func (f *fakeCluster) permit(user, rule, namespace string) {
	if f.allow[user] == nil {
		f.allow[user] = map[string]bool{}
	}
	f.allow[user][rule+"@"+namespace] = true
}

func (f *fakeCluster) bind(kind, name, namespace string) {
	f.bindings = append(f.bindings, map[string]any{"metadata": map[string]any{"name": "b", "namespace": namespace},
		"subjects": []any{map[string]any{"kind": kind, "name": name, "namespace": namespace}}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeCluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	for prefix, status := range f.fail {
		if strings.HasPrefix(r.URL.Path, prefix) {
			writeJSON(w, status, map[string]any{"kind": "Status", "code": status})
			return
		}
	}
	path := r.URL.Path
	switch {
	case r.Method == http.MethodPost && path == "/apis/authorization.k8s.io/v1/subjectaccessreviews":
		var review struct {
			Spec struct {
				User  string            `json:"user"`
				Attrs map[string]string `json:"resourceAttributes"`
			} `json:"spec"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &review)
		a := review.Spec.Attrs
		rule := a["verb"] + " " + a["resource"]
		if a["subresource"] != "" {
			rule += "/" + a["subresource"]
		}
		allowed := f.allow[review.Spec.User]["* *@"] || f.allow[review.Spec.User][rule+"@"+a["namespace"]] ||
			f.allow[review.Spec.User][rule+"@"]
		writeJSON(w, http.StatusCreated, map[string]any{"status": map[string]any{"allowed": allowed}})
	case r.Method == http.MethodGet && (path == "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings" ||
		path == "/apis/rbac.authorization.k8s.io/v1/rolebindings"):
		items := []any{}
		for _, b := range f.bindings {
			ns := b["metadata"].(map[string]any)["namespace"]
			if (ns == "") == strings.HasSuffix(path, "clusterrolebindings") {
				items = append(items, b)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/pods") && strings.Count(path, "/") == 5:
		items := []any{}
		for p, obj := range f.objects {
			if strings.HasPrefix(p, path+"/") {
				items = append(items, obj)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	case r.Method == http.MethodGet:
		if obj, ok := f.objects[path]; ok {
			writeJSON(w, http.StatusOK, obj)
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"kind": "Status", "code": 404})
	case r.Method == http.MethodDelete:
		obj, ok := f.objects[path]
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"kind": "Status", "code": 404})
			return
		}
		var options struct {
			Preconditions struct {
				UID string `json:"uid"`
			} `json:"preconditions"`
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &options)
		if options.Preconditions.UID != obj["metadata"].(map[string]any)["uid"] {
			writeJSON(w, http.StatusConflict, map[string]any{"kind": "Status", "code": 409})
			return
		}
		delete(f.objects, path)
		f.deleted = append(f.deleted, path)
		writeJSON(w, http.StatusOK, map[string]any{"kind": "Status", "status": "Success"})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"kind": "Status", "code": 405})
	}
}

func (f *fakeCluster) start() (*httptest.Server, *kube) {
	server := httptest.NewServer(f)
	k, _ := viaProxy(server.URL)
	return server, k
}
