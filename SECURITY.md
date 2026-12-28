# Security

KubeProof handles leaked credentials, so we take reports seriously.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting on this repository
(Security tab, "Report a vulnerability"). Include what you found, how to reproduce it and what an
attacker could do with it.

We aim to reply within 3 days and to fix critical issues within 14 days. We will credit you, unless
you would rather we did not.

## Please do not

- Test against clusters, accounts or credentials that are not yours.
- Submit real leaked credentials to a public KubeProof instance. Use the samples, or `make_demo`.

## Scope

In scope: the backend, the website, the scanner, the agent and the deploy manifests in this repository.
Especially welcome: anything that makes KubeProof call a live credential dead, lets a workspace read
another's findings, or lets the server make an agent delete something it should not.

The design and its known gaps are in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
