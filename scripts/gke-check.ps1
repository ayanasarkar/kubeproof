# Checks KubeProof against a real GKE cluster and adds the result to EVALUATION.md.
#
# Before running:
#   1. gcloud container clusters get-credentials <CLUSTER> --region <REGION> --project <PROJECT>
#   2. Start the backend: cd backend; .\.venv\Scripts\Activate.ps1; python manage.py runserver
# Then, from the repo folder:  .\scripts\gke-check.ps1
#
# It makes a service account with no permissions, gets a 10-minute token for it,
# asks KubeProof about the token, and deletes the account straight away. Deleting the
# account makes the token stop working. The token is never printed or saved.

param([string]$Api = "http://127.0.0.1:8000/api")
$ErrorActionPreference = "Stop"

$context = kubectl config current-context
if ($context -notlike "gke_*") {
    throw "kubectl is pointed at '$context', not a GKE cluster. Run gcloud container clusters get-credentials first."
}
Write-Host "Cluster: $context"

kubectl create serviceaccount kubeproof-check -n default | Out-Null
try {
    $token = kubectl create token kubeproof-check -n default --duration 10m
    $body = @{ credential = "$token"; source = "scripts/gke-check.ps1 (real GKE cluster)" } | ConvertTo-Json
    $finding = Invoke-RestMethod -Method Post -Uri "$Api/analyze/" -ContentType "application/json" -Body $body
}
finally {
    Remove-Variable token -ErrorAction SilentlyContinue
    kubectl delete serviceaccount kubeproof-check -n default | Out-Null
    Write-Host "Deleted the kubeproof-check service account, so the token no longer works."
}

$cluster = if ($finding.cluster) { "$($finding.cluster.provider) $($finding.cluster.name) ($($finding.cluster.location))" } else { "-" }
Write-Host ""
Write-Host "Signature : $($finding.signature)"
Write-Host "Status    : $($finding.status)"
Write-Host "Cluster   : $cluster"
foreach ($note in $finding.limits) { Write-Host "Limit     : $note" }

if ($finding.signature -ne "verified") {
    Write-Host ""
    Write-Host "The signature was not verified. Send the 'Limit' lines above to the team." -ForegroundColor Yellow
    exit 1
}

$evaluation = Join-Path $PSScriptRoot "..\EVALUATION.md"
$row = "| GKE (real cluster) | $(Get-Date -Format 'dd MMM yyyy') | $($finding.signature) | $($finding.status) | $cluster |"
$text = Get-Content $evaluation -Raw
if ($text -match [regex]::Escape("| GKE | not run yet | | | |")) {
    $text = $text.Replace("| GKE | not run yet | | | |", $row)
} else {
    $text = $text.TrimEnd() + "`n$row`n"
}
Set-Content -Path $evaluation -Value $text -Encoding utf8 -NoNewline
Write-Host ""
Write-Host "Added to EVALUATION.md: $row" -ForegroundColor Green
