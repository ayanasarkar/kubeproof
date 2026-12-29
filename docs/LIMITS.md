# What KubeProof cannot prove

Said plainly, so nobody reads more into a result than the evidence supports. Every finding also lists
its own limits.

## Without the owner's agent

- **"Possibly live" is the strongest thing it will say.** Proving a credential works would mean
  using it. KubeProof checks only that it is real (signature, CA) and that nothing public shows it dead.
- **It cannot see a revocation done inside the cluster.** Deleting a pod, a Secret or a service
  account leaves no public trace. Only the owner's agent can confirm that.
- **Self-managed clusters show fewer public signs.** Without a public issuer URL there is no JWKS to
  re-check, so only expiry and a CA change are visible from outside.

## With the owner's agent

- **Client certificates are never proven dead by the agent.** Kubernetes cannot revoke them. They die
  when they expire or the CA is replaced, and KubeProof sees the CA change from outside.
- **"Defanged" is not "dead".** No role is bound to the identity today; someone could bind one tomorrow.
- **The agent trusts its own API server.** If the cluster itself is compromised, its answers are too.
- **Without `secrets-addon.yaml`,** legacy and bootstrap token checks answer "unknown".

## Detection

- The scanner finds Kubernetes credentials in plain text, base64 and nested YAML. It does not decrypt
  sealed or SOPS secrets, read images, or scan git history (run it on a checkout of each commit, or
  use a history scanner and send what it finds).
- Identity and cluster names read from a credential are what it claims about itself. They are
  proof only when the signature or CA check passed.

## Evaluation

- The numbers in EVALUATION.md come from generated credentials and simulated providers and clusters.
- `e2e/RESULTS.md` comes from a real kube-apiserver and etcd (Kubernetes 1.30, 1.32, 1.33), with real
  tokens, RBAC and deletions, but no kubelet or controller manager: pods never start, deleted pods are
  not replaced, and legacy token Secrets are not filled in, so legacy tokens are tested only in simulation.
- `scripts/gke-check.ps1` adds rows from a real GKE cluster, and DEMO.md shows the loop on kind.
  We have not yet run it on a real leak, in a real company, at scale.
- We have not measured how often Kubernetes credentials leak in public, nor how fast they die today.
  That measurement is the first item in [PRODUCT.md](PRODUCT.md).
