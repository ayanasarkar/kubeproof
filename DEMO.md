# The demo

The whole loop, find, prove, route, kill, prove it dead, in about three minutes. Two ways:

- **A. On a laptop, no cluster.** `kubeproof-agent demo-cluster` simulates the cluster.
- **B. On a real kind cluster.** The same steps against a real API server.

## A. On a laptop

You need Python 3.12+, Node 22+ and Go 1.22+. Use four terminals, all from the repo root.

**1. Make a pretend cluster and a leaked token**

```bash
cd backend && python manage.py migrate && python manage.py make_demo --out ../demo
```

This writes `demo/jwks.json` (the pretend cluster's public key), `demo/leaked-token.txt` (a token
bound to the pod `payments/deployer-6b7f9c-x2k4q`) and `demo/ci/deploy.env` (the token committed
by mistake).

**2. Start KubeProof (terminal 1)**

```bash
cd backend
LOCAL_JWKS_FILE=../demo/jwks.json LOCAL_JWKS_ISSUER=https://kubernetes.default.svc.cluster.local \
  DEAD_CONFIRM_SECONDS=30 python manage.py runserver
```

On Windows PowerShell, set each one first: `$env:LOCAL_JWKS_FILE="..\demo\jwks.json"` and so on.

**3. Start the website (terminal 2)**

```bash
cd frontend && npm install && npm run dev        # http://localhost:5173
```

**4. Register the cluster as its owner**

On **Clusters**, fill in an owner name (say "Acme Payments") and a contact, choose
**Managed cluster**, press **Get a code**. The page shows a code like `kubeproof:abc123`. Make the
proof with the pretend cluster's key and paste it in:

```bash
cd backend && python manage.py make_demo --out ../demo --proof abc123
```

In a real cluster this is `kubectl create token default --audience kubeproof:abc123`.

**5. Connect an agent**

Press **Connect an agent** under the cluster, then run the command it shows, adding `-allow-kill`:

```bash
cd agent && go build -o kubeproof-agent .
./kubeproof-agent enroll -server http://localhost:5173 -code kpe_... -out ../demo/agent.json -allow-kill
```

Choose **Kill it when nothing depends on it** for the cluster.

**6. The leak is found (terminal 3)**

```bash
cd scanner && go build -o ../kubeproof-scan . && cd ..
./kubeproof-scan -send demo/ci
```

The scanner finds the token in `deploy.env`. KubeProof verifies its signature, names Acme Payments
as the owner (high confidence: a registered cluster) and shows it as **Possibly live**.

**7. The owner's cluster kills it (terminal 4)**

```bash
./agent/kubeproof-agent demo-cluster -token-file demo/leaked-token.txt &   # the simulated cluster
./agent/kubeproof-agent once -config demo/agent.json -k8s-url http://127.0.0.1:8001 -allow-kill
```

The agent sees the pod still exists with the token's UID and that its ReplicaSet will start a new
one, deletes exactly that pod, checks again, and reports, signed:
`finding 1 (bound_pod): dead, action killed -> live (dead once; KubeProof confirms with a second check ...)`.

Why not dead yet: a real API server keeps accepting a just-deleted pod's token for about 10 seconds
(it caches logins), so KubeProof waits for a second look. After 15 seconds:

```bash
sleep 16 && ./agent/kubeproof-agent once -config demo/agent.json -k8s-url http://127.0.0.1:8001 -allow-kill
# finding 1 (bound_pod): dead, action none -> dead
```

On Windows PowerShell: `Start-Sleep 16; .\agent\kubeproof-agent.exe once -config demo\agent.json -k8s-url http://127.0.0.1:8001 -allow-kill`.
In production the agent runs continuously (`run`), so this happens by itself on its next poll.

**8. Proof**

Open the finding: **Dead**, confirmed by the owner's agent, the time it lived after it was found, the
timeline with ledger hashes, and the death certificate. Then check the certificate yourself,
without trusting the website:

```bash
curl -s http://127.0.0.1:8000/api/certificates/<id>/ > certificate.json
./agent/kubeproof-agent verify -server http://127.0.0.1:8000 certificate.json   # valid, exit 0
```

Change one character of `certificate.json` and run it again: it fails.

**Variations worth showing**

- Choose **Ask me before each kill** for the cluster: the agent kills nothing until you press **Approve
  kill** on the finding, and the approval lapses after an hour.

- `demo-cluster -bare-pod`: the pod has no controller, so the agent refuses to kill and the finding
  says why.
- Without `-allow-kill`, or with the policy on "Check and report": the agent confirms the token is
  **Live** and changes nothing.

## B. On a real kind cluster

The same flow against a real API server. kind's issuer is `https://kubernetes.default.svc.cluster.local`.

```bash
kind create cluster --name kubeproof-demo
kubectl get --raw /openid/v1/jwks > demo/jwks.json

kubectl create namespace payments
kubectl -n payments create serviceaccount deployer
kubectl -n payments create deployment deployer --image=registry.k8s.io/pause:3.9
kubectl -n payments patch deployment deployer -p '{"spec":{"template":{"spec":{"serviceAccountName":"deployer"}}}}'
POD=$(kubectl -n payments get pod -l app=deployer -o jsonpath='{.items[0].metadata.name}')
kubectl -n payments create token deployer --bound-object-kind Pod --bound-object-name "$POD" \
  --duration 24h > demo/leaked-token.txt
mkdir -p demo/ci && echo "KUBE_TOKEN=$(cat demo/leaked-token.txt)" > demo/ci/deploy.env
```

Then steps 2 to 6 as above, with the registration proof from the real cluster:

```bash
kubectl create token default --audience kubeproof:abc123 --duration 10m
```

For step 7, use the real API server instead of `demo-cluster`:

```bash
kubectl proxy --port 8001 &
./agent/kubeproof-agent once -config demo/agent.json -k8s-url http://127.0.0.1:8001 -allow-kill
kubectl -n payments get pods      # the old pod is gone, the Deployment started a new one
sleep 16 && ./agent/kubeproof-agent once -config demo/agent.json -k8s-url http://127.0.0.1:8001 -allow-kill  # confirms: dead
```

Through `kubectl proxy` the agent uses your own kubeconfig's rights. In production it runs in the
cluster with the narrow roles in [deploy/agent](deploy/agent/README.md), which needs KubeProof on https.

## Filming it

Show, in order: the leaked token in `deploy.env`, the scanner failing, the finding as Possibly live
with the owner named, the agent's one line, the finding turning Dead with the time it lived, the
certificate page, and `verify` passing and then failing on a tampered file. Under two minutes.
