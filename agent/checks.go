package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

// check is one question from KubeProof: is this leaked credential still alive here?
// It carries names, UIDs and a salted hash. It never carries the credential.
type check struct {
	CheckID          string   `json:"check_id"`
	FindingID        int      `json:"finding_id"`
	Fingerprint      string   `json:"fingerprint"`
	Kind             string   `json:"kind"`
	Namespace        string   `json:"namespace"`
	ServiceAccount   bound    `json:"serviceaccount"`
	Pod              *bound   `json:"pod"`
	Secret           *bound   `json:"secret"`
	Node             *bound   `json:"node"`
	LegacySecret     string   `json:"legacy_secret"`
	BootstrapTokenID string   `json:"bootstrap_token_id"`
	CAFingerprint    string   `json:"ca_fingerprint"`
	User             string   `json:"user"`
	Groups           []string `json:"groups"`
	MatchSalt        string   `json:"match_salt"`
	MatchHash        string   `json:"match_hash"`
	ExpiresAt        *string  `json:"expires_at"`
	KillAllowed      bool     `json:"kill_allowed"`
}

type bound struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

type impact struct {
	Pods []string `json:"pods"`
	Safe bool     `json:"safe"`
	Why  string   `json:"why"`
}

type permissionCheck struct {
	What    string `json:"what"`
	Allowed bool   `json:"allowed"`
}

type permissions struct {
	Tier    string            `json:"tier"` // admin, high, medium, low, none or unknown
	Summary string            `json:"summary"`
	Checks  []permissionCheck `json:"checks"`
}

type result struct {
	Verdict     string         // dead, alive, defanged or unknown. Never "dead" without proof.
	Reason      string         // one plain sentence
	Observed    map[string]any // what the agent saw, for the signed record
	Action      string         // none, killed or kill_refused
	Impact      *impact
	Permissions *permissions
}

func unknown(format string, args ...any) result {
	return result{Verdict: "unknown", Reason: fmt.Sprintf(format, args...), Action: "none"}
}

func dead(format string, args ...any) result {
	return result{Verdict: "dead", Reason: fmt.Sprintf(format, args...), Action: "none"}
}

func alive(format string, args ...any) result {
	return result{Verdict: "alive", Reason: fmt.Sprintf(format, args...), Action: "none"}
}

// checker answers checks against one cluster.
type checker struct {
	kube     *kube
	caBundle func() ([]byte, error) // the cluster's root CA certificates, PEM
	canKill  bool                   // started with -allow-kill
	kills    *killBudget
	now      func() time.Time
}

func (c *checker) evaluate(ch check) result {
	var r result
	switch ch.Kind {
	case "bound_pod", "bound_secret", "bound_node", "service_account":
		r = c.boundToken(ch)
	case "legacy_secret":
		r = c.legacySecret(ch)
	case "bootstrap":
		r = c.bootstrap(ch)
	case "client_cert":
		r = c.clientCert(ch)
	default:
		r = unknown("This agent does not know how to check %q yet.", ch.Kind)
	}
	if r.Action == "" {
		r.Action = "none"
	}
	if r.Verdict == "alive" && ch.Kind != "bootstrap" { // a bootstrap token lets a machine join; RBAC is not the point
		c.review(ch, &r)
	}
	// A defanged credential is killed too: anyone could give it a role tomorrow.
	if (r.Verdict == "alive" || r.Verdict == "defanged") && ch.KillAllowed {
		c.kill(ch, &r)
	}
	return r
}

// serviceAccount checks that the service account still exists with the UID in the token.
// Kubernetes refuses a token whose service account was deleted or replaced.
func (c *checker) serviceAccount(ch check) (*result, error) {
	ns, err := name(ch.Namespace)
	if err != nil {
		return nil, err
	}
	sa, err := name(ch.ServiceAccount.Name)
	if err != nil {
		return nil, err
	}
	var o object
	found, err := c.kube.get("/api/v1/namespaces/"+ns+"/serviceaccounts/"+sa, &o)
	if err != nil {
		return nil, err
	}
	if !found {
		r := dead("The service account %s/%s no longer exists, so Kubernetes rejects every token made for it.", ch.Namespace, ch.ServiceAccount.Name)
		return &r, nil
	}
	if ch.ServiceAccount.UID != "" && o.Metadata.UID != ch.ServiceAccount.UID {
		r := dead("The service account %s/%s was deleted and made again (its UID changed), so tokens for the old one are rejected.", ch.Namespace, ch.ServiceAccount.Name)
		return &r, nil
	}
	return nil, nil
}

// boundObject checks the pod, Secret or node a token is bound to.
func (c *checker) boundObject(ch check) (*result, string, error) {
	var path, what string
	var b *bound
	switch ch.Kind {
	case "bound_pod":
		ns, err := name(ch.Namespace)
		if err != nil {
			return nil, "", err
		}
		pn, err := name(ch.Pod.Name)
		if err != nil {
			return nil, "", err
		}
		path, what, b = "/api/v1/namespaces/"+ns+"/pods/"+pn, "pod "+ch.Namespace+"/"+ch.Pod.Name, ch.Pod
	case "bound_secret":
		ns, err := name(ch.Namespace)
		if err != nil {
			return nil, "", err
		}
		sn, err := name(ch.Secret.Name)
		if err != nil {
			return nil, "", err
		}
		path, what, b = "/api/v1/namespaces/"+ns+"/secrets/"+sn, "Secret "+ch.Namespace+"/"+ch.Secret.Name, ch.Secret
	case "bound_node":
		nn, err := name(ch.Node.Name)
		if err != nil {
			return nil, "", err
		}
		path, what, b = "/api/v1/nodes/"+nn, "node "+ch.Node.Name, ch.Node
	default:
		return nil, "", nil
	}
	var o object
	found, err := c.kube.get(path, &o)
	if err != nil {
		return nil, what, err
	}
	if !found {
		r := dead("The %s that the token is bound to no longer exists, so Kubernetes rejects the token.", what)
		return &r, what, nil
	}
	if b.UID != "" && o.Metadata.UID != b.UID {
		r := dead("A new %s with the same name exists, but the token was bound to the old one (a different UID), so it is rejected.", what)
		return &r, what, nil
	}
	return nil, what, nil
}

func (c *checker) boundToken(ch check) result {
	if (ch.Kind == "bound_pod" && ch.Pod == nil) || (ch.Kind == "bound_secret" && ch.Secret == nil) || (ch.Kind == "bound_node" && ch.Node == nil) {
		return unknown("The check names no %s to look at.", strings.TrimPrefix(ch.Kind, "bound_"))
	}
	if r, err := c.serviceAccount(ch); err != nil {
		return unknown("Could not check the service account: %v.", err)
	} else if r != nil {
		return *r
	}
	r, what, err := c.boundObject(ch)
	if err != nil {
		return unknown("Could not check the %s: %v.", what, err)
	}
	if r != nil {
		return *r
	}
	until := ""
	if ch.ExpiresAt != nil {
		until = " until it expires on " + *ch.ExpiresAt
	}
	if ch.Kind == "service_account" {
		if ch.ServiceAccount.UID == "" {
			return unknown("The service account %s/%s exists, but the token does not say which one it was made for, so the agent cannot tell whether it is the same one.", ch.Namespace, ch.ServiceAccount.Name)
		}
		return alive("The service account %s/%s still exists with the UID in the token, so the token is accepted%s.", ch.Namespace, ch.ServiceAccount.Name, until)
	}
	return alive("The %s and its service account still exist with the UIDs in the token, so the token is accepted%s.", what, until)
}

func (c *checker) sameSecret(ch check, value []byte) (bool, bool) {
	if ch.MatchSalt == "" || ch.MatchHash == "" {
		return false, false // nothing to compare with
	}
	salt, err := hex.DecodeString(ch.MatchSalt)
	if err != nil {
		return false, false
	}
	sum := sha256.Sum256(append(salt, value...))
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(ch.MatchHash)) == 1, true
}

// legacySecret checks a token from a kubernetes.io/service-account-token Secret. Kubernetes
// accepts it only while that Secret exists and still holds exactly this token.
func (c *checker) legacySecret(ch check) result {
	ns, err := name(ch.Namespace)
	if err != nil {
		return unknown("Could not check the Secret: %v.", err)
	}
	sn, err := name(ch.LegacySecret)
	if err != nil {
		return unknown("Could not check the Secret: %v.", err)
	}
	var o object
	found, err := c.kube.get("/api/v1/namespaces/"+ns+"/secrets/"+sn, &o)
	if err != nil {
		return unknown("Could not read the Secret %s/%s: %v. Give the agent the secrets add-on to check legacy tokens.", ch.Namespace, ch.LegacySecret, err)
	}
	if !found {
		return dead("The Secret %s/%s that held the token no longer exists, so Kubernetes rejects it.", ch.Namespace, ch.LegacySecret)
	}
	if since := o.Metadata.Labels["kubernetes.io/legacy-token-invalid-since"]; since != "" {
		return dead("Kubernetes marked this unused legacy token invalid on %s, so it is rejected.", since)
	}
	if same, compared := c.sameSecret(ch, o.Data["token"]); compared && !same {
		return dead("The Secret %s/%s now holds a different token, so the leaked one is rejected.", ch.Namespace, ch.LegacySecret)
	} else if !compared {
		return unknown("The Secret %s/%s exists, but there was nothing to compare its token with.", ch.Namespace, ch.LegacySecret)
	}
	if r, err := c.serviceAccount(ch); err != nil {
		return unknown("Could not check the service account: %v.", err)
	} else if r != nil {
		return *r
	}
	return alive("The Secret %s/%s still holds this exact token (matched by a salted hash), so it works until the Secret is deleted. Legacy tokens never expire.", ch.Namespace, ch.LegacySecret)
}

// bootstrap checks a node bootstrap token, kept in kube-system as bootstrap-token-<id>.
func (c *checker) bootstrap(ch check) result {
	if !bootstrapID.MatchString(ch.BootstrapTokenID) {
		return unknown("The bootstrap token ID %q is not valid.", ch.BootstrapTokenID)
	}
	secretName := "bootstrap-token-" + ch.BootstrapTokenID
	var o object
	found, err := c.kube.get("/api/v1/namespaces/kube-system/secrets/"+secretName, &o)
	if err != nil {
		return unknown("Could not read kube-system/%s: %v.", secretName, err)
	}
	if !found {
		return dead("The bootstrap token's Secret kube-system/%s no longer exists, so the token is rejected.", secretName)
	}
	if expiration := string(o.Data["expiration"]); expiration != "" {
		if at, err := time.Parse(time.RFC3339, expiration); err == nil && !at.After(c.now()) {
			return dead("The bootstrap token expired on %s.", at.UTC().Format("02 Jan 2006 15:04 MST"))
		}
	}
	if same, compared := c.sameSecret(ch, o.Data["token-secret"]); compared && !same {
		return dead("The Secret kube-system/%s now holds a different secret, so the leaked token is rejected.", secretName)
	} else if !compared {
		return unknown("kube-system/%s exists, but there was nothing to compare it with.", secretName)
	}
	return alive("The Secret kube-system/%s still holds this token, so a machine could still join the cluster with it.", secretName)
}

// clientCert checks whether the cluster still trusts the CA the leaked certificate came from.
// It never says "dead": a cluster can use a separate CA for clients, which the agent cannot see.
func (c *checker) clientCert(ch check) result {
	bundle, err := c.caBundle()
	if err != nil {
		return unknown("Could not read the cluster's CA certificates: %v.", err)
	}
	for _, fp := range certFingerprints(bundle) {
		if fp == strings.ToLower(ch.CAFingerprint) {
			return alive("The cluster still trusts the CA that signed the leaked certificate, and Kubernetes cannot revoke a client certificate.")
		}
	}
	return unknown("This cluster's root CA is not the one in the leaked file. Either the CA was replaced, or the cluster checks client certificates with a separate CA that the agent cannot see, so it does not call it dead.")
}

func certFingerprints(bundle []byte) []string {
	var out []string
	for {
		var block *pem.Block
		block, bundle = pem.Decode(bundle)
		if block == nil {
			return out
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			sum := sha256.Sum256(cert.Raw)
			out = append(out, hex.EncodeToString(sum[:]))
		}
	}
}

// --- what it may do -------------------------------------------------------------------

type subject struct {
	user   string
	groups []string
	sa     *bound // set for service accounts
	ns     string
}

func subjectOf(ch check) subject {
	if ch.Kind == "client_cert" {
		return subject{user: ch.User, groups: append([]string{"system:authenticated"}, ch.Groups...)}
	}
	sa := ch.ServiceAccount
	return subject{
		user:   "system:serviceaccount:" + ch.Namespace + ":" + sa.Name,
		groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + ch.Namespace, "system:authenticated"},
		sa:     &sa, ns: ch.Namespace,
	}
}

type probe struct {
	what, verb, group, resource, subresource string
	namespaced                               bool
	tier                                     string
}

var probes = []probe{
	{"do anything in the cluster", "*", "*", "*", "", false, "admin"},
	{"create ClusterRoleBindings (make itself admin)", "create", "rbac.authorization.k8s.io", "clusterrolebindings", "", false, "admin"},
	{"impersonate other users", "impersonate", "", "users", "", false, "admin"},
	{"read Secrets in every namespace", "get", "", "secrets", "", false, "high"},
	{"create pods in its namespace", "create", "", "pods", "", true, "high"},
	{"run commands in pods in its namespace", "create", "", "pods", "exec", true, "high"},
	{"read Secrets in its namespace", "get", "", "secrets", "", true, "medium"},
	{"list pods in its namespace", "list", "", "pods", "", true, "low"},
}

var tierRank = map[string]int{"none": 0, "low": 1, "medium": 2, "high": 3, "admin": 4}

// review asks the cluster what the identity may do (SubjectAccessReview: no credential
// needed), and marks it defanged when no role grants it anything.
func (c *checker) review(ch check, r *result) {
	s := subjectOf(ch)
	ns := s.ns
	if ns == "" {
		ns = "default"
	}
	p := &permissions{Tier: "none"}
	for _, pr := range probes {
		attrs := map[string]string{"verb": pr.verb, "group": pr.group, "resource": pr.resource}
		if pr.subresource != "" {
			attrs["subresource"] = pr.subresource
		}
		if pr.namespaced {
			attrs["namespace"] = ns
		}
		review := map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview",
			"spec": map[string]any{"user": s.user, "groups": s.groups, "resourceAttributes": attrs}}
		var answer struct {
			Status struct {
				Allowed bool `json:"allowed"`
			} `json:"status"`
		}
		if _, err := c.kube.do("POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews", review, &answer); err != nil {
			r.Permissions = &permissions{Tier: "unknown", Summary: "Could not ask the cluster what it may do: " + err.Error()}
			return
		}
		p.Checks = append(p.Checks, permissionCheck{What: pr.what, Allowed: answer.Status.Allowed})
		if answer.Status.Allowed && tierRank[pr.tier] > tierRank[p.Tier] {
			p.Tier = pr.tier
		}
	}
	var can []string
	for _, pc := range p.Checks {
		if pc.Allowed {
			can = append(can, pc.What)
		}
	}
	if len(can) == 0 {
		p.Summary = "None of the checked actions are allowed."
	} else {
		p.Summary = "It may " + strings.Join(can, ", ") + "."
	}
	r.Permissions = p
	// system:masters skips RBAC entirely, so it can never be defanged by removing bindings.
	if p.Tier == "none" && !hasGroup(s.groups, "system:masters") {
		if boundAnywhere, err := c.hasBindings(s); err == nil && !boundAnywhere {
			r.Verdict = "defanged"
			r.Reason += " No RoleBinding or ClusterRoleBinding names it, and none of the checked actions are allowed, so it can do no more than any signed-in identity."
		}
	}
}

func hasGroup(groups []string, g string) bool {
	for _, x := range groups {
		if x == g {
			return true
		}
	}
	return false
}

type bindingList struct {
	Items []struct {
		Metadata meta `json:"metadata"`
		Subjects []struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"subjects"`
	} `json:"items"`
}

// hasBindings reports whether any RoleBinding or ClusterRoleBinding names the subject,
// or one of its own groups (not the groups every identity has).
func (c *checker) hasBindings(s subject) (bool, error) {
	generic := map[string]bool{"system:authenticated": true, "system:serviceaccounts": true}
	for _, path := range []string{"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "/apis/rbac.authorization.k8s.io/v1/rolebindings"} {
		var list bindingList
		if _, err := c.kube.get(path, &list); err != nil {
			return true, err
		}
		for _, item := range list.Items {
			for _, sub := range item.Subjects {
				switch {
				case s.sa != nil && sub.Kind == "ServiceAccount" && sub.Name == s.sa.Name && (sub.Namespace == s.ns || sub.Namespace == "" && item.Metadata.Namespace == s.ns):
					return true, nil
				case sub.Kind == "User" && sub.Name == s.user:
					return true, nil
				case sub.Kind == "Group" && hasGroup(s.groups, sub.Name) && !generic[sub.Name]:
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// --- killing it ---------------------------------------------------------------------------

// killBudget stops a misbehaving or compromised server from asking for many kills at once.
type killBudget struct {
	perHour int
	times   []time.Time
}

func (b *killBudget) take(now time.Time) bool {
	var recent []time.Time
	for _, t := range b.times {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	b.times = recent
	if len(recent) >= b.perHour {
		return false
	}
	b.times = append(b.times, now)
	return true
}

// kill removes the one object that makes the credential work, but only when the owner allowed
// it (policy on the server, -allow-kill here), the object is exactly the one the leaked
// credential names (UID or salted hash, checked above), and nothing breaks.
func (c *checker) kill(ch check, r *result) {
	if !c.canKill {
		r.Reason += " The owner allows kills, but this agent was started without -allow-kill, so it changed nothing."
		return
	}
	switch ch.Kind {
	case "legacy_secret", "bound_secret", "bound_pod", "bootstrap":
	default:
		r.Reason += " The agent does not kill this kind of credential by itself; see the kill plan."
		return
	}
	refuse := func(pods []string, why string) {
		r.Action, r.Impact = "kill_refused", &impact{Pods: pods, Safe: false, Why: why}
	}
	ns, err := name(ch.Namespace)
	if err != nil && ch.Kind != "bootstrap" {
		refuse(nil, err.Error())
		return
	}
	var path, uid, what string
	switch ch.Kind {
	case "legacy_secret", "bound_secret":
		secretName := ch.LegacySecret
		if ch.Kind == "bound_secret" {
			secretName = ch.Secret.Name
		}
		sn, err := name(secretName)
		if err != nil {
			refuse(nil, err.Error())
			return
		}
		users, err := c.podsUsing(ch.Namespace, secretName)
		if err != nil {
			refuse(nil, "Could not check which pods use the Secret: "+err.Error())
			return
		}
		if len(users) > 0 {
			refuse(users, "Pods still read this Secret, so deleting it could break them. Move them to short-lived tokens first.")
			return
		}
		var o object
		if _, err := c.kube.get("/api/v1/namespaces/"+ns+"/secrets/"+sn, &o); err != nil {
			refuse(nil, err.Error())
			return
		}
		if ch.Kind == "bound_secret" && o.Metadata.UID != ch.Secret.UID {
			refuse(nil, "The Secret changed since it was checked.")
			return
		}
		if ch.Kind == "legacy_secret" {
			if same, compared := c.sameSecret(ch, o.Data["token"]); !same || !compared {
				refuse(nil, "The Secret changed since it was checked.")
				return
			}
		}
		path, uid, what = "/api/v1/namespaces/"+ns+"/secrets/"+sn, o.Metadata.UID, "the Secret "+ch.Namespace+"/"+secretName
	case "bound_pod":
		pn, err := name(ch.Pod.Name)
		if err != nil {
			refuse(nil, err.Error())
			return
		}
		var p pod
		if _, err := c.kube.get("/api/v1/namespaces/"+ns+"/pods/"+pn, &p); err != nil {
			refuse(nil, err.Error())
			return
		}
		if p.Metadata.UID != ch.Pod.UID {
			refuse(nil, "The pod changed since it was checked.")
			return
		}
		managed, by := p.managed()
		if !managed {
			refuse([]string{ch.Namespace + "/" + ch.Pod.Name}, "It is a bare pod: nothing would start it again, so deleting it would stop the workload.")
			return
		}
		path, uid, what = "/api/v1/namespaces/"+ns+"/pods/"+pn, ch.Pod.UID, "the pod "+ch.Namespace+"/"+ch.Pod.Name+" (its "+by+" starts a new one)"
	case "bootstrap":
		secretName := "bootstrap-token-" + ch.BootstrapTokenID
		var o object
		if _, err := c.kube.get("/api/v1/namespaces/kube-system/secrets/"+secretName, &o); err != nil {
			refuse(nil, err.Error())
			return
		}
		if same, compared := c.sameSecret(ch, o.Data["token-secret"]); !same || !compared {
			refuse(nil, "The bootstrap token changed since it was checked.")
			return
		}
		path, uid, what = "/api/v1/namespaces/kube-system/secrets/"+secretName, o.Metadata.UID, "the bootstrap token kube-system/"+secretName
	}
	if uid == "" {
		refuse(nil, "The object has no UID to pin the deletion to.")
		return
	}
	if !c.kills.take(c.now()) {
		refuse(nil, fmt.Sprintf("The agent already killed %d credentials in the last hour, its limit.", c.kills.perHour))
		return
	}
	if err := c.kube.deleteExactly(path, uid); err != nil {
		refuse(nil, "Deleting failed: "+err.Error())
		return
	}
	again := c.evaluate(check{
		Kind: ch.Kind, Namespace: ch.Namespace, ServiceAccount: ch.ServiceAccount, Pod: ch.Pod, Secret: ch.Secret,
		LegacySecret: ch.LegacySecret, BootstrapTokenID: ch.BootstrapTokenID, MatchSalt: ch.MatchSalt,
		MatchHash: ch.MatchHash, ExpiresAt: ch.ExpiresAt,
	})
	if again.Verdict != "dead" {
		r.Action, r.Reason = "killed", r.Reason+" The agent deleted "+what+", but the check afterwards said: "+again.Reason
		return
	}
	*r = result{Verdict: "dead", Action: "killed", Impact: &impact{Safe: true, Why: "Nothing depended on it."},
		Permissions: r.Permissions, // what it could do until it was killed
		Reason:      "The agent deleted " + what + ". Then it checked again: " + lowerFirst(again.Reason)}
}

func (c *checker) podsUsing(namespace, secretName string) ([]string, error) {
	ns, err := name(namespace)
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []pod `json:"items"`
	}
	if _, err := c.kube.get("/api/v1/namespaces/"+ns+"/pods", &list); err != nil {
		return nil, err
	}
	var users []string
	for _, p := range list.Items {
		if p.uses(secretName) {
			users = append(users, namespace+"/"+p.Metadata.Name)
		}
	}
	return users, nil
}

// lowerFirst lets a sentence continue after a colon: "checked again: the pod ...".
func lowerFirst(s string) string {
	if s == "" || s[0] < 'A' || s[0] > 'Z' {
		return s
	}
	return string(s[0]+'a'-'A') + s[1:]
}
