[CmdletBinding()]
param(
    [string] $SourceSha = $env:ALCOMD_V4_SOURCE_SHA,
    [switch] $RequireRecordedPair
)
$ErrorActionPreference = 'Stop'
$workspace = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$record = Join-Path $workspace 'release-metadata/v4-source.json'
if (Test-Path -LiteralPath $record) {
    $pair = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
    if ($pair.schema -ne 1 -or $pair.repository -ne 'https://github.com/ALCOMD/ALCOMD.git') {
        throw 'The prepared paired-source record is invalid.'
    }
    if (-not [string]::IsNullOrEmpty($SourceSha) -and $SourceSha -cne $pair.commit) {
        throw 'The workflow paired v4 source differs from the prepared source commit.'
    }
    $SourceSha = $pair.commit
} elseif ($RequireRecordedPair) {
    throw 'release-prepare must record release-metadata/v4-source.json before the source release commit.'
} elseif ([string]::IsNullOrEmpty($SourceSha)) {
    $config = Get-Content -LiteralPath (Join-Path $workspace 'alcomd3.config.json') -Raw | ConvertFrom-Json
    $SourceSha = [string] $config.releaseAutomation.v4DevelopmentSourceSha
}
if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') {
    throw 'ALCOMD_V4_SOURCE_SHA must identify one complete lowercase v4 commit.'
}
$pairedRoot = [System.IO.Path]::GetFullPath((Join-Path (Split-Path $workspace -Parent) 'ALCOMD'))
if ($pairedRoot -eq $workspace) { throw 'The source and paired source directories must differ.' }
if (Test-Path -LiteralPath $pairedRoot) {
    if (-not (Test-Path -LiteralPath (Join-Path $pairedRoot '.git'))) {
        throw 'The paired-source directory already contains unrelated files.'
    }
    $changes = & git -C $pairedRoot status --porcelain=v1 --untracked-files=all
    if ($LASTEXITCODE -ne 0 -or $changes) { throw 'The paired-source checkout must be clean.' }
    $origin = & git -C $pairedRoot remote get-url origin
    if ($LASTEXITCODE -ne 0 -or $origin -cne 'https://github.com/ALCOMD/ALCOMD.git') {
        throw 'The paired-source checkout has an unexpected origin.'
    }
} else {
    & git init --initial-branch=pair $pairedRoot
    if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the paired-source checkout.' }
    & git -C $pairedRoot remote add origin 'https://github.com/ALCOMD/ALCOMD.git'
    if ($LASTEXITCODE -ne 0) { throw 'Could not set the paired-source origin.' }
}
& git -C $pairedRoot fetch --depth=1 origin $SourceSha
if ($LASTEXITCODE -ne 0) { throw 'Could not fetch the exact paired v4 source.' }
& git -C $pairedRoot checkout --detach $SourceSha
if ($LASTEXITCODE -ne 0) { throw 'Could not select the exact paired v4 source.' }
$actual = & git -C $pairedRoot rev-parse --verify HEAD
if ($LASTEXITCODE -ne 0 -or $actual -cne $SourceSha) { throw 'Paired-source HEAD differs.' }
$changes = & git -C $pairedRoot status --porcelain=v1 --untracked-files=all
if ($LASTEXITCODE -ne 0 -or $changes) { throw 'Paired-source checkout is not clean.' }
$headers = @{ Accept = 'application/vnd.github+json'; 'X-GitHub-Api-Version' = '2022-11-28' }
if (-not [string]::IsNullOrEmpty($env:GH_TOKEN)) {
    $headers.Authorization = "Bearer $env:GH_TOKEN"
}
$commit = Invoke-RestMethod -Uri "https://api.github.com/repos/ALCOMD/ALCOMD/commits/$SourceSha" -Headers $headers
if ($commit.sha -cne $SourceSha -or $commit.commit.verification.verified -ne $true -or $commit.commit.verification.reason -cne 'valid') {
    throw 'GitHub did not verify the selected paired v4 commit signature.'
}
if (-not [string]::IsNullOrEmpty($env:GITHUB_ENV)) {
    "ALCOMD_V4_SOURCE_SHA=$SourceSha" | Out-File -LiteralPath $env:GITHUB_ENV -Encoding utf8 -Append
}
Write-Output "Verified paired v4 source $SourceSha using GitHub-hosted signature evidence."
