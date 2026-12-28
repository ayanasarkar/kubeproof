# The problem

> Leaked Kubernetes credentials stay usable for months or years, because nobody can safely confirm
> they have been killed. KubeProof has each cluster's owner kill the leaked credential from inside the
> cluster, then proves it is dead, without anyone ever using it.

## 1. Telling owners does not kill leaked secrets

- GitGuardian's 2026 report found that 64% of valid secrets leaked in 2022 still worked in 2026.
  [State of Secrets Sprawl 2026](https://www.gitguardian.com/state-of-secrets-sprawl-report-2026)
- Truffle Security reported that 81% of leaked secrets it reported in the previous year still worked
  six months later. Its conclusion is that notification alone is not enough.
  [Business Wire, 4 Nov 2026](https://www.financialcontent.com/article/bizwire-2026-11-4-truffle-security-launches-secrets-revocation-program-to-revoke-14-million-leaked-secrets)
- An earlier Truffle study found that most developers who deleted a leaked secret from a repo never
  revoked the key itself. [Most publicly leaked keys are never revoked](https://trufflesecurity.com/blog/most-publicly-leaked-keys-are-never-revoked)
- At web scale, Stock et al. found that only 5.8% of 35,832 security notifications sent to site owners
  were ever received. [USENIX Security 2016](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/stock)

## 2. What does work: the issuer kills the key

When Google started disabling leaked keys itself, instead of only notifying owners, the share left
active fell from 72% to 11% (as reported by Truffle Security). In November 2026 Truffle launched the
Secrets Revocation Program: issuers such as Hugging Face, Notion, Vercel and Twilio join, and Truffle
sends them verified live leaks to revoke.
[BleepingComputer](https://www.bleepingcomputer.com/news/security/truffle-security-launches-program-to-revoke-14-million-live-secrets/)

That model needs **one issuer per credential type** that can be asked to revoke.

## 3. Kubernetes has no issuer to ask

- **Every cluster is its own issuer.** A service account token is signed by the cluster's own key.
  There is no central party to join a revocation program, and no API on the internet that says
  "this token is revoked".
- **Client certificates cannot be revoked at all.** CIS Kubernetes Benchmark 3.1.1 says not to use
  them for users, because Kubernetes has no certificate revocation. An admin certificate that
  leaks works until it expires (often a year) or the cluster's CA is replaced.
  [CIS 3.1.1, via Tenable](https://tenable.com/audits/items/CIS_Kubernetes_v1.23_v1.0.1_Level_1_Master.audit:d21d4a746a494fe16227b8a7328bb4da)
- **Legacy tokens never expire.** Secret-based service account tokens are marked invalid only after
  a year without use (`kubernetes.io/legacy-token-invalid-since`), and only on clusters that run the
  cleaner. [KEP-2799](https://www.kubernetes.dev/resources/keps/2799/),
  [Kubernetes docs](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/)
- **Killing the wrong thing breaks production.** A bound token dies when the pod, Secret or service
  account it is bound to is deleted, but deleting the service account kills every workload that uses
  it, and rotating the signing key kills every token in the cluster.
  [Google Cloud: bound service account tokens](https://cloud.google.com/blog/products/containers-kubernetes/kubernetes-bound-service-account-tokens/)
- **The usual way to check a leaked key is to log in with it.** Scanners such as TruffleHog "verify"
  a secret by using it. For someone else's cluster, that is unauthorized access, so a finder who
  wants to stay legal cannot confirm a Kubernetes leak at all, and an owner cannot prove the fix worked.

## 4. The gap

| | Find leaks | Prove real without using | Route to the cluster's owner | Kill safely | Prove dead |
|---|---|---|---|---|---|
| Secret scanners (TruffleHog, GitGuardian, GitHub) | yes | no: they log in | to the repo owner only | no | no |
| Issuer revocation programs | via scanners | no | to the issuer | issuer does | issuer's word |
| Kubernetes itself | no | n/a | n/a | by hand, risky | no |
| **KubeProof** | yes | **yes** | **yes, with proof of ownership** | **yes, by the owner's own agent** | **yes, signed** |

## 5. Why now

- Kubernetes moved to bound tokens (1.22, stable) that name the exact pod or Secret they depend on,
  so killing one credential, and only that one, is finally possible.
- Issuer revocation has just been shown to work at scale (section 2), and issuers have started
  joining programs for it. Kubernetes is the large credential family that such a program cannot cover.

## What we have not proven yet

- How often Kubernetes credentials, specifically, leak. The numbers above are for all secrets. Our
  next step is a measurement on public sources (see [PRODUCT.md](PRODUCT.md)).
- That cluster owners will install an agent. The design keeps it read-only by default so the ask is
  small, but this needs real users.

See [LIMITS.md](LIMITS.md) for what KubeProof itself cannot prove.
