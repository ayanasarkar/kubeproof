# Makes the "Expired GKE token" and "Forged GKE token" samples from your GKE test cluster.
#
# Before running:
#   gcloud container clusters get-credentials <CLUSTER> --region <REGION> --project <PROJECT>
# Then, from the repo folder:  .\scripts\gke-sample.ps1
#
# It takes about 11 minutes: the token has to expire before it is safe to publish.
# Keep the cluster running until judging ends, or the sample can no longer be verified.

$ErrorActionPreference = "Stop"
$context = kubectl config current-context
if ($context -notlike "gke_*") {
    throw "kubectl is pointed at '$context', not a GKE cluster. Run gcloud container clusters get-credentials first."
}

$samples = Join-Path $PSScriptRoot "..\backend\findings\samples"
$python = Join-Path $PSScriptRoot "..\backend\.venv\Scripts\python.exe"
$manage = Join-Path $PSScriptRoot "..\backend\manage.py"

kubectl create serviceaccount kubeproof-sample -n default | Out-Null
try {
    # ASCII on purpose: Windows PowerShell's ">" writes UTF-16, which the backend cannot read.
    kubectl create token kubeproof-sample -n default --duration 10m | Set-Content -Encoding ascii (Join-Path $samples "gke-expired.txt")
    Write-Host "Saved the token. Waiting 11 minutes for it to expire..."
    Start-Sleep -Seconds 660
}
finally {
    kubectl delete serviceaccount kubeproof-sample -n default | Out-Null
}

$issuer = (kubectl get --raw /.well-known/openid-configuration | ConvertFrom-Json).issuer
Write-Host "Cluster issuer: $issuer"
& $python $manage make_samples --gke-issuer $issuer
Write-Host ""
Write-Host "Done. Commit backend/findings/samples/gke-expired.txt and gke-forged.txt." -ForegroundColor Green
