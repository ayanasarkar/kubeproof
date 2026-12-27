These samples are for the KubeProof demo. Every credential here is invented,
or (gke-expired.txt) a real token that expired long ago. None of them works.

gke-expired.txt is not generated. To add it, from the team's GKE test cluster:
  kubectl create serviceaccount kubeproof-sample
  kubectl create token kubeproof-sample --duration 10m > gke-expired.txt
Wait 10 minutes, then delete the service account. The signature still verifies
with Google's public keys while the cluster exists, and the token is dead.
