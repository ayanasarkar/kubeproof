# n8n alerts

The KubeProof backend sends four events to n8n: a finding first becomes high or critical
(`finding.urgent`), it is proven dead (`finding.dead`, with how long it lived), the owner's cluster
confirms it works (`finding.live`), or it is a working admin certificate (`finding.live_unrevocable`).
This workflow checks the shared secret and posts a short message to a Discord channel.
It never receives the credential or its fingerprint.

Tested end to end with self-hosted n8n 2.50: scanner, then backend, then n8n, then Discord.

## Set it up (about 10 minutes)

1. **Discord:** Server Settings > Integrations > Webhooks > New Webhook. Pick the channel and copy the webhook URL.
2. **n8n:** create a workflow, open its menu and choose Import from File. Pick `n8n/kubeproof-alerts.json`.
3. Open the **Settings** node. Set `secret` to a long random string and `discordWebhookUrl` to the URL from step 1.
4. **Publish** the workflow, then copy the Production URL from the **KubeProof alert** node.
5. In `backend/.env`:

   ```
   N8N_WEBHOOK_URL=<the Production URL from step 4>
   N8N_WEBHOOK_SECRET=<the same secret as step 3>
   APP_BASE_URL=http://localhost:5173
   ```

   Restart the backend.

## Test it

Analyze the "Admin kubeconfig" sample. The channel shows:

```
KubeProof alert: CRITICAL finding #1
Cluster: not identified
Why: The client certificate is in the group system:masters, which has full control of a cluster. ...
Likely owner: example-shop.test (low)
Found at: sample: Admin kubeconfig
Open: http://localhost:5173/findings/1
```

- A request with the wrong secret gets 401 and sends nothing.
- Low and medium findings send nothing.
- Each finding sends `finding.urgent` once. The other events are sent when its liveness changes to that state.

## n8n Cloud

KubeProof calls n8n, not the other way round, so n8n Cloud works even while the backend runs
on a laptop. The backend only needs to reach n8n's Production URL.
