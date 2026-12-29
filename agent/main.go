// kubeproof-agent checks leaked Kubernetes credentials from inside the cluster they
// came from, and never uses them.
//
// KubeProof found a leak and says which cluster it belongs to. The cluster's owner runs
// this agent there. It asks the cluster: does the pod, Secret or service account the
// token is bound to still exist with the same UID? Does the legacy token Secret still
// hold exactly this token (compared by a salted hash)? Does the cluster still trust the
// CA the leaked certificate came from? What may this identity do? It signs what it saw
// and sends it to KubeProof, which turns it into a verdict and, when the credential is
// dead, a death certificate anyone can verify.
//
// With -allow-kill, and only when the owner turned kills on in KubeProof, it also deletes
// the one object that keeps the credential working, if nothing depends on it.
//
//	kubeproof-agent enroll -server https://kubeproof.example.com -code kpe_... [-allow-kill]
//	kubeproof-agent run    -config agent.json [-allow-kill] [-k8s-url http://127.0.0.1:8001]
//	kubeproof-agent once   -config agent.json          # one round, then exit
//	kubeproof-agent verify certificate.json            # check a death certificate offline
//	kubeproof-agent selftest                           # run every decision against a simulated cluster
//	kubeproof-agent demo-cluster -token-file leaked.txt # a simulated cluster on localhost, for demos
//
// No third-party code: the standard library only, so the whole agent can be read in an afternoon.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const version = "0.2.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errOut, "usage: kubeproof-agent enroll | run | once | verify | selftest | demo-cluster | version")
		return 2
	}
	switch args[0] {
	case "enroll":
		return cmdEnroll(args[1:], out, errOut)
	case "run":
		return cmdRun(args[1:], out, errOut, false)
	case "once":
		return cmdRun(args[1:], out, errOut, true)
	case "verify":
		return cmdVerify(args[1:], out, errOut)
	case "selftest":
		return cmdSelftest(args[1:], out, errOut)
	case "demo-cluster":
		return cmdDemoCluster(args[1:], out, errOut)
	case "version":
		fmt.Fprintln(out, version)
		return 0
	}
	fmt.Fprintf(errOut, "unknown command %q\n", args[0])
	return 2
}

func cmdEnroll(args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	flags.SetOutput(errOut)
	server := flags.String("server", "", "KubeProof's address, e.g. https://kubeproof.example.com")
	code := flags.String("code", "", "the one-time code from the Register page")
	path := flags.String("out", "agent.json", "where to write the agent's config (it holds the private key)")
	agentName := flags.String("name", "", "a name for this agent (default: the host name)")
	allowKill := flags.Bool("allow-kill", false, "declare that this agent may kill credentials when the owner allows it")
	if flags.Parse(args) != nil || *server == "" || *code == "" {
		fmt.Fprintln(errOut, "usage: kubeproof-agent enroll -server URL -code CODE [-out agent.json] [-name NAME] [-allow-kill]")
		return 2
	}
	if err := checkServer(*server); err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	if _, err := os.Stat(*path); err == nil {
		fmt.Fprintf(errOut, "%s already exists. Use another -out, or delete it first.\n", *path)
		return 2
	}
	if *agentName == "" {
		*agentName, _ = os.Hostname()
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	answer, err := enrollAt(*server, *code, *agentName, *allowKill, pub)
	if err != nil {
		fmt.Fprintln(errOut, "enrolling failed:", err)
		return 1
	}
	c := config{Server: strings.TrimRight(*server, "/"), AgentID: answer.AgentID, ClusterID: answer.Cluster.ID,
		CanKill: *allowKill, ServerKey: answer.ServerKey, Seed: base64.StdEncoding.EncodeToString(priv.Seed())}
	if err := saveConfig(*path, c); err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	fmt.Fprintf(out, "Enrolled as %s for the cluster registered by %s. Wrote %s (keep it secret: it holds the agent's key).\n",
		answer.AgentID, answer.Cluster.OwnerName, *path)
	fmt.Fprintln(out, "In the cluster: kubectl -n kubeproof create secret generic kubeproof-agent --from-file=agent.json="+*path)
	return 0
}

func cmdRun(args []string, out, errOut io.Writer, once bool) int {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(errOut)
	configPath := flags.String("config", envOr("KUBEPROOF_AGENT_CONFIG", "agent.json"), "the file `enroll` wrote")
	k8sURL := flags.String("k8s-url", "", "Kubernetes API address, e.g. http://127.0.0.1:8001 from kubectl proxy (default: in-cluster)")
	caFile := flags.String("ca-file", "", "the cluster's root CA, for client certificate checks (default: the pod's ca.crt)")
	allowKill := flags.Bool("allow-kill", false, "kill a leaked credential when the owner allows it and nothing depends on it")
	maxKills := flags.Int("max-kills-per-hour", 10, "stop killing after this many in an hour")
	if flags.Parse(args) != nil {
		return 2
	}
	c, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	key, err := c.key()
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	var cluster *kube
	if *k8sURL != "" {
		cluster, err = viaProxy(*k8sURL)
	} else {
		cluster, err = inCluster()
	}
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	bundle := func() ([]byte, error) {
		path := *caFile
		if path == "" {
			path = serviceAccountDir + "/ca.crt"
		}
		return os.ReadFile(path)
	}
	if *allowKill && !c.CanKill {
		fmt.Fprintln(errOut, "This agent was enrolled without -allow-kill, so KubeProof will never ask it to kill. Enroll again to change that.")
	}
	k := &checker{kube: cluster, caBundle: bundle, canKill: *allowKill, kills: &killBudget{perHour: *maxKills}, now: time.Now}
	a := &api{base: c.Server, id: c.AgentID, key: key, now: time.Now}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	fmt.Fprintf(out, "kubeproof-agent %s: agent %s, checking for %s (kills %s)\n", version, c.AgentID, c.Server, onOff(*allowKill))
	for {
		wait, err := round(a, k, out)
		if err != nil {
			fmt.Fprintln(errOut, err)
			if once {
				return 1
			}
		}
		if once {
			return 0
		}
		select {
		case <-stop:
			fmt.Fprintln(out, "stopping")
			return 0
		case <-time.After(wait):
		}
	}
}

// round fetches the work, answers every check and reports. It returns how long to wait.
func round(a *api, k *checker, out io.Writer) (time.Duration, error) {
	w, err := a.work()
	if err != nil {
		return 30 * time.Second, err
	}
	var problems []string
	for _, ch := range w.Checks {
		r := k.evaluate(ch)
		env, err := attest(a.key, ch, r, time.Now())
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		answer, err := a.report(env)
		if err != nil {
			problems = append(problems, fmt.Sprintf("finding %d: %v", ch.FindingID, err))
			continue
		}
		status := answer.Liveness
		if r.Verdict == "dead" && answer.Liveness != "dead" && answer.Pending != nil {
			status += " (dead once; KubeProof confirms with a second check after Kubernetes' login cache expires)"
		}
		fmt.Fprintf(out, "finding %d (%s): %s, action %s -> %s\n", ch.FindingID, ch.Kind, r.Verdict, r.Action, status)
	}
	wait := time.Duration(max(w.PollSeconds, 5)) * time.Second
	if len(problems) > 0 {
		return wait, errors.New(strings.Join(problems, "; "))
	}
	return wait, nil
}

func onOff(b bool) string {
	if b {
		return "allowed when the owner turns them on"
	}
	return "off"
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
