# KubeProof as a product

## One line

Revocation for credentials that have no central issuer, starting with Kubernetes: find the leak,
get it to the owner, kill it from inside their cluster, and prove it is dead.

## Who it is for

| Who | Pain | What they get |
|---|---|---|
| **Platform and security teams** running many clusters (first customer) | A scanner flags a kubeconfig in a repo. Rotating it safely takes hours of digging, and nobody can prove it is done | The agent finds what the credential depends on, kills only that, and hands auditors a signed certificate |
| **Secret scanning vendors and bug bounty platforms** | They find Kubernetes credentials but cannot verify or route them without logging in | An API: prove it real offline, route it to a registered owner, get a death certificate back |
| **Researchers and finders** | Reporting a leak to an unknown cluster owner goes nowhere | A legal way to confirm and route it, and to see it die |
| **Cloud providers** (later) | They are the issuer for managed clusters, but each cluster signs its own tokens | A per-cluster revocation endpoint they could build into GKE, EKS and AKS |

## Wedge

Start where nobody else can act: **self-issued credentials**. Truffle Security's revocation program
works because issuers join it. A Kubernetes cluster is its own issuer, so there is no one to join.
The agent makes each cluster able to join.

After Kubernetes, the same agent pattern fits other self-hosted issuers: Vault, internal OIDC
providers, database users, SSH certificate authorities.

## Pricing (to test)

| Plan | For | Price idea |
|---|---|---|
| Open source | The scanner, the agent, verify | Free (Apache-2.0 recommended) |
| Team | Hosted KubeProof, up to 10 clusters, Discord or Slack alerts | per cluster per month |
| Business | SSO, audit export, kill policies per namespace, SLA on re-checks | per cluster per month |
| API | Scanners and bug bounty platforms: verify, route, certificates | per verified leak |

The open source agent is what builds trust: owners must be able to read every line that runs in
their cluster.

## Metric that matters

**Median time to dead**, from the moment a leak is found to signed proof it no longer works. It is
on the Findings page today. Industry baseline from the research: most leaked secrets still work
after six months (see [PROBLEM.md](PROBLEM.md)).

## Roadmap

**Now (this repository):** scanner, offline verification, registry with proof of ownership,
workspaces and scanner keys, the agent (checks, safe kills, signed observations), public re-checks,
death certificates, ledger, alerts; a GitHub Action with SARIF for the Security tab; "ask me before each
kill"; an end-to-end test against a real Kubernetes API server on three versions; signed releases.

**Next 4 weeks: evidence**

1. Measure the problem: scan public GitHub commits and public CI logs for Kubernetes credentials for
   a month (only offline checks, no logins), and publish how many are real and how many still look
   alive over time. This is the number a YC application needs.
2. Five design partners: platform teams that install the read-only agent on a staging cluster.
3. Beyond the real API server test: a full kind cluster in CI, and GKE and EKS rows, with the agent
   running inside the cluster.

**Next 3 months: product**

- GitHub App: scan pushes and pull requests, comment, and open the kill flow.
- Slack alerts and a Helm chart for the agent.
- Kill policies per namespace, and approvals from Slack.
- Server key in a KMS with rotation.
- Ledger heads published to a public transparency log.

**Later:** an issuer API for scanner vendors, support for Vault and OIDC issuers, and working with
cloud providers on a native revocation endpoint.

## Honest risks

- **Agent adoption.** Asking teams to run something in their cluster is a big ask. Mitigations:
  read-only by default, stdlib-only Go small enough to review, no inbound ports.
- **Cloud providers could build it.** They could, for their own managed clusters. Self-managed and
  multi-cloud clusters stay, and so does the routing between finders and owners.
- **Unknown size.** We have not measured how many Kubernetes credentials leak. That is step 1 above.

## For a YC application

- The problem in one sentence: leaked Kubernetes credentials cannot be revoked or even safely checked,
  so they stay live for months.
- Why us: we built a working loop that proves a Kubernetes credential dead without anyone using it
  (cite the evaluation and the demo), and we will have the measurement from step 1.
- Traction to aim for before applying: the leak measurement published, design partners with the agent
  installed, and the median time to dead from real kills.
