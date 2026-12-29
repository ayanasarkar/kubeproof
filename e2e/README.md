# End-to-end test against a real Kubernetes API server

`real_cluster.py` starts `etcd` and `kube-apiserver` (the binaries every cluster runs), creates real
service accounts, pods, RBAC and tokens, leaks the tokens into files, and runs the whole loop with the
real `kubeproof-scan`, the real KubeProof backend and the real `kubeproof-agent`. The agent reaches the
API server only with its own service account, so it has exactly the rights in `deploy/agent/`.

After every round it compares KubeProof's verdict with **ground truth: does the API server itself still
accept the leaked token?** Only this harness ever uses the tokens, to find that out. KubeProof never does.

Rounds: check and report; kill policy on but the kill add-on missing (the delete must be refused by RBAC);
add-on installed (the agent kills what is safe and refuses the bare pod); the owner deletes a service
account by hand. Each kill is confirmed by a second check after Kubernetes' 10-second login cache.

It found a real bug in an earlier version: right after a pod is deleted, the API server keeps accepting
its token for about 10 seconds, so a single "it's gone" from the agent was not yet proof of death.
That is why `OWNER_DEAD_CONFIRM_SECONDS` exists.

## Run it

Linux or macOS (on Windows, use WSL), with Go and Python, from the repo root:

```bash
pip install -r backend/requirements.txt
V=1.32.0; mkdir -p /tmp/k8s
curl -fsSL https://github.com/kubernetes-sigs/controller-tools/releases/download/envtest-v$V/envtest-v$V-linux-amd64.tar.gz \
  | tar xz -C /tmp/k8s --strip-components=2          # use darwin-arm64 or darwin-amd64 on a Mac
python e2e/real_cluster.py --assets /tmp/k8s         # writes e2e/RESULTS.md, exits 1 on any disagreement
```

CI runs it on Kubernetes 1.30, 1.32 and 1.33.

## What it does not cover

There is no kubelet or controller manager: pods never start, a deleted pod is not replaced, and the
built-in aggregated roles (`edit`, `view`) are empty, so the test uses its own Role. Legacy token Secrets
are not filled in without the controller manager, so legacy tokens are covered by the simulated tests
(`kubeproof-agent selftest`) only. Managed providers (GKE, EKS, AKS) are covered by `scripts/gke-check.ps1`.
