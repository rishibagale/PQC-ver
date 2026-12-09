<#
.SYNOPSIS
Creates Artifact Registry repository (if missing) and triggers remote Cloud Build + Cloud Run deployment.
Note: User must authorize gcloud (`gcloud auth login`), select/create a billing-enabled project,
and explicitly approve API enablement / IAM policy changes per Google Cloud skill safety rules.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectId,

    [string]$Region = "us-central1",
    [string]$RepoName = "pqc-scanner",
    [string]$ServiceName = "pqc-worker"
)

$ErrorActionPreference = "Stop"

Write-Host "Target Project: $ProjectId | Region: $Region | Service: $ServiceName"
Write-Host "Ensuring Artifact Registry repository '$RepoName' exists..."
gcloud artifacts repositories describe $RepoName --location=$Region --project=$ProjectId --quiet 2>$null
if ($LASTEXITCODE -ne 0) {
    gcloud artifacts repositories create $RepoName `
        --repository-format=docker `
        --location=$Region `
        --project=$ProjectId `
        --description="PQC Readiness Scanner worker images" `
        --quiet
}

Write-Host "Submitting remote C++20 build, ctest verification, and Cloud Run deploy to Cloud Build..."
gcloud builds submit . `
    --config=cloudbuild.yaml `
    --project=$ProjectId `
    --region=$Region `
    --substitutions="_REGION=$Region,_REPO=$RepoName,_SERVICE=$ServiceName" `
    --quiet

Write-Host "Fetching Cloud Run service URL..."
gcloud run services describe $ServiceName --region=$Region --project=$ProjectId --format="value(status.url)" --quiet
