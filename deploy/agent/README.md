# Installing kubeproof-agent

The agent runs in your cluster and answers one question for KubeProof: is this leaked credential
still alive? It only makes outbound https requests to KubeProof. It needs no inbound port.

## 1. Enroll

On KubeProof, open **Clusters**, register your cluster if you have not, and press **Connect an agent**.
You get a one-time code (valid one hour). Then, on any computer:

```bash
kubeproof-agent enroll -server https://<your KubeProof> -code kpe_... -name prod-eu
# add -allow-kill only if this agent may ever kill (step 4)
```

This writes `agent.json`, which holds the agent's private key. Keep it secret.

## 2. Install (read-only)

```bash
kubectl apply -f kubeproof-agent.yaml
kubectl -n kubeproof create secret generic kubeproof-agent --from-file=agent.json=agent.json
```

What the read-only role allows, and why:

| Rule | Why |
|---|---|
| `get` pods, serviceaccounts, nodes | Is the object a leaked token is bound to still there, with the same UID? |
| `list` pods | Before a kill, which pods still use a Secret (nothing is deleted without step 4) |
| `create` subjectaccessreviews | What may the leaked identity do? Asking does not use its credential |
| `list` rolebindings, clusterrolebindings | Is any role bound to it at all? |

The pod runs as non-root with a read-only filesystem, no capabilities and the default seccomp profile.

## 3. Optional: legacy and bootstrap tokens

```bash
kubectl apply -f secrets-addon.yaml
```

Adds `get` on Secrets (by name only, no list or watch). The agent hashes the token it finds with the
salt KubeProof sent and compares hashes. The token never leaves the cluster. Without this, those
checks answer "unknown", never "dead".

## 4. Optional: kills

A kill needs **all three**:

1. `kubectl apply -f kill-addon.yaml` (delete pods and Secrets),
2. the agent enrolled with `-allow-kill` and started with `-allow-kill`,
3. **Kill it when nothing depends on it**, or **Ask me before each kill**, chosen for the cluster on
   KubeProof's Clusters page. With the second, the agent kills only what a person approved on the
   finding, within the hour.

Even then, the agent deletes only the pod or Secret the leaked credential depends on, pinned by UID
or by the token's salted hash, only if a controller will start the pod again or no pod uses the
Secret, and at most 10 objects an hour (`-max-kills-per-hour`). Anything else is refused, and the
finding says what depends on it.

```bash
kubectl -n kubeproof patch deployment kubeproof-agent --type json \
  -p '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"-allow-kill"}]'
```

## Checking it works

```bash
kubectl -n kubeproof logs deploy/kubeproof-agent
kubeproof-agent selftest          # the agent's 22 decisions against a simulated cluster
```

The agent also shows as "last seen" on the Clusters page.

## Removing it

Press **Remove** next to the agent on the Clusters page (its key stops working at once), then
`kubectl delete -f kubeproof-agent.yaml -f secrets-addon.yaml -f kill-addon.yaml`.

## After a kill

The agent reports the credential dead right after it deletes what the credential depended on, but
KubeProof calls it dead only after the agent sees the same again at least 15 seconds later: the API
server keeps accepting the token for about 10 seconds, from its login cache. The running agent does
this second check by itself on its next poll.

## Checking the image

Release images are signed in GitHub Actions with cosign, keyless. Before installing:

```bash
cosign verify ghcr.io/ayanasarkar/kubeproof-agent:0.2.0 \
  --certificate-identity-regexp 'https://github.com/ayanasarkar/kubeproof/.github/workflows/release.yml@refs/tags/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Building the image

```bash
docker build -t ghcr.io/<you>/kubeproof-agent:0.1.0 agent
```

Then change `image:` in `kubeproof-agent.yaml`.
