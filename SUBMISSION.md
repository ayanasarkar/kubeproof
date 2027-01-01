# KubeProof: submission text

Copy each part into the matching field on Craftora. Fill in the two links at the end.

## Name

KubeProof

## Tagline

Leaked Kubernetes keys can't be revoked. KubeProof kills them from inside the cluster and proves they're dead.

## Problem statement

Leaked Kubernetes credentials stay usable for months, because nobody can safely confirm they have
been killed. Other secrets get revoked by their issuer: when Google started disabling leaked keys
itself, the share left active fell from 72% to 11%. Kubernetes has no issuer to ask. Every cluster
signs its own tokens, client certificates cannot be revoked at all (CIS Kubernetes Benchmark 3.1.1),
and the usual way to check a leaked cluster key is to log in with it, which is unauthorized access to
someone else's cluster.

## Description

Finding leaked secrets is solved. Getting them killed is not: 81% of leaked keys reported to their
owners still worked six months later (Truffle Security), and 64% of valid secrets leaked in 2022
still worked in 2026 (GitGuardian).

KubeProof closes the loop for Kubernetes, without anyone ever using the leaked credential:

- **Find:** the scanner searches repos and CI for tokens and kubeconfigs, also inside base64 and
  nested YAML, and fails the build when it finds one.
- **Prove:** KubeProof checks the token's signature against the cluster's public keys (GKE, EKS,
  AKS), or the kubeconfig's CA against the API server, offline.
- **Route:** cluster owners register by proving control, without handing over a working key. A
  leak from their cluster then reaches them, and only with proof it is theirs.
- **Kill:** the open-source KubeProof agent runs inside the owner's cluster. It checks whether the
  pod, Secret or service account the token depends on still exists with the same UID, compares a
  stored token by salted hash, and asks the cluster what the identity may do. If the owner allows it,
  it deletes exactly the one object that keeps the credential working, and only when nothing depends on it.
- **Prove it dead:** KubeProof issues a signed death certificate (DSSE, Ed25519) that carries the
  agent's own signed observation. Anyone can verify it offline. Every step is in a hash-chained ledger.

**What makes it different**

- It never uses the credential: not to check it, not to kill it, not to prove it dead.
- It never calls a live credential dead. Errors give "unknown", a public sign of death must be seen
  twice, and the owner's cluster can overrule a public verdict.
- Kills need three locks open (an RBAC add-on, a flag on the agent, the owner's policy), are pinned
  to the exact object by UID, refuse anything that would break a workload, and stop at 10 an hour.
- The headline metric is **time to dead**: from the moment a leak is found to signed proof it no
  longer works.
- It says what it could not check, on every finding.

**Results**

21 of 21 credential types got the expected verdict with 0 network connections; 8 of 8 public
re-check scenarios and 22 of 22 agent decisions in a simulated cluster were correct, with 0 live
credentials called dead; the scanner found 4 of 4 hidden leaks. The full loop (scan, verify, route,
agent kill, certificate, offline verify, tamper rejected) runs on a laptop in three minutes. All of it
is in EVALUATION.md and DEMO.md. The credentials and clusters are simulated; real-cluster rows come
from scripts/gke-check.ps1.

**Built with**

Go (scanner and agent, standard library only), Django REST Framework and PostgreSQL (API), React and
TypeScript (website), SSOJet (sign-in), n8n (Discord alerts), ElevenLabs (spoken voice notes on alerts).

## Links

- Repository: https://github.com/ayanasarkar/kubeproof
- Live demo: <your Render link>
- Video: <your video link>

---

Add this paragraph under "What makes it different" once SSOJet sign-in works on the live site:

> Findings can name real companies, so each team works in its own workspace behind SSOJet sign-in,
> using SSOJet's official SDK. The session is an encrypted cookie, so no token ever reaches the browser.
