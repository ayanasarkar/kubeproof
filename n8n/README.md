# n8n alerts

The KubeProof backend sends four events to n8n: a finding first becomes high or critical
(`finding.urgent`), it is proven dead (`finding.dead`, with how long it lived), the owner's cluster
confirms it works (`finding.live`), or it is a working admin certificate (`finding.live_unrevocable`).
This workflow checks the shared secret, answers KubeProof at once, and posts a short message to a
Discord channel. With an ElevenLabs key it also attaches a spoken voice note (below).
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

## Voice notes with ElevenLabs (optional)

An alert people can hear: each Discord message gets a short spoken voice note made with ElevenLabs
text to speech, for example *"Heads up. The owner's cluster confirms that leaked credential 7 still
works. Open KubeProof to kill it."* Discord shows it as an audio player, so on a phone it plays
without opening anything.

**What ElevenLabs sees:** only the event, the risk level and the finding number. The spoken line never
names the cluster, the owner, the repository or the file, because findings can name real companies.
Those stay in the text message.

**If it fails, nothing is lost:** a wrong key, no credits left or ElevenLabs being down only means the
alert goes out as text alone. KubeProof gets its answer before the speech is made, so a slow voice
never makes the backend time out.

### Turn it on (about 5 minutes)

1. Make a free account at elevenlabs.io and create an API key in its settings. Use a key for this
   alone, so you can delete it without breaking anything else.
2. In n8n, open the **Settings** node and set `elevenLabsApiKey` to that key. Leave it empty to keep
   voice notes off.
3. Optional: `elevenLabsVoiceId` picks the voice (the default is a voice from ElevenLabs' own examples;
   copy another voice's ID from Voices in ElevenLabs), and `elevenLabsModel` picks the model
   (default `eleven_multilingual_v2`). `elevenLabsApiUrl` stays `https://api.elevenlabs.io`.
4. Publish the workflow again.

Analyze the "Admin kubeconfig" sample: the Discord message now has an audio player with
*"KubeProof alert. A critical risk Kubernetes credential has leaked. Finding 1."*

Each voice note is 70 to 110 characters, so ElevenLabs' free monthly credits cover roughly a hundred
alerts. The free plan asks you to credit ElevenLabs when you publish its audio, and is not for
commercial use.

### How it was tested

On n8n 2.50.23, against stand-ins for ElevenLabs and a Discord webhook that record what arrives:

| Case | Result |
|---|---|
| Urgent finding, voice on | Discord gets the text and `kubeproof-finding-7.mp3` (`audio/mpeg`) in one message |
| Proven dead | Spoken: "...proven dead, 12 minutes after it was found." |
| ElevenLabs rejects the key (401) | Text alert only |
| ElevenLabs down (500) | Text alert only |
| No key set | Text alert only, ElevenLabs never called |
| Wrong shared secret | 401, nothing sent anywhere |

In every case KubeProof got its answer in about 0.1 seconds, and no spoken line contained a cluster,
owner or repository name.

## n8n Cloud

KubeProof calls n8n, not the other way round, so n8n Cloud works even while the backend runs
on a laptop. The backend only needs to reach n8n's Production URL.
