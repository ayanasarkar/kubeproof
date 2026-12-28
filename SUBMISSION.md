# KubeProof: submission text

Copy each part into the matching field on Craftora. Fill in the two links at the end.

## Name

KubeProof

## Tagline

Whose cluster is this? Trace a leaked Kubernetes key to its owner without ever using it.

## Description

Kubernetes credentials leak into public code, CI logs and chat every day. Whoever finds one is
stuck: the key rarely says whose it is, and checking it the usual way means logging in to someone
else's cluster. So most leaks go unreported.

KubeProof solves that. Give it a service account token, an EKS token or a kubeconfig, and it tells
you which cluster the key belongs to, how urgent the leak is and who to tell, all without logging in.

**How it works**

- **Find:** the KubeProof scanner searches a folder or a CI build for Kubernetes credentials,
  including ones hidden in base64 inside Kubernetes Secrets and CI variables, or indented inside
  Helm values. It exits with an error when it finds one, so it can fail a build.
- **Prove:** KubeProof checks a token's signature against the cluster's public keys from GKE, EKS
  or AKS, and can match a kubeconfig's CA to the API server's certificate.
- **Name:** it names the likely owner (cloud project, AWS account, certificate names, server
  address) with a confidence level and the evidence behind every guess.
- **Report:** it writes a disclosure report with the risk and why, where the key was found, and a
  proof receipt the owner can check for themselves.

**What makes it different**

- It never uses the key. It reads it offline and fetches only public keys, from an allow list.
  The strongest thing it will say is "possibly live", because proving more would mean logging in.
- Every finding lists what could not be checked and why, so nobody reads more into a result than
  the evidence supports.
- Cluster owners can register, but only by proving control: a token made for a one-time KubeProof
  code, or a certificate signed by their CA. Neither proof is a working key. After that, any leak
  from their cluster names them and shows their contact.
- It understands real-world shapes: legacy tokens, static and bootstrap tokens, OIDC refresh
  tokens, kubeconfigs from the gcloud and aws tools (which hold no secret), short-lived EKS tokens,
  and local test clusters like kind, which it rates low.
- High and critical findings go to the team's Discord through an n8n workflow. The alert never
  contains the key.

**Results**

In our evaluation, KubeProof gave the expected verdict for 21 of 21 credential types, made 0
network connections while analyzing them, and found 4 of 4 credentials hidden the way real leaks
are. The full table is in EVALUATION.md in the repository.

**Built with**

Go (scanner), Django REST Framework (API), React and TypeScript (website), n8n (alerts).

## Links

- Repository: https://github.com/ayanasarkar/kubeproof
- Live demo: <your Render link>
- Video: <your video link>

---

Add this paragraph under "What makes it different" once SSOJet sign-in works on the live site:

> Findings can name real companies, so the dashboard sits behind SSOJet sign-in, using SSOJet's
> official SDK. The session is an encrypted cookie, so no token ever reaches the browser.
