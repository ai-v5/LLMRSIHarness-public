param(
    [switch]$IncludeClippy
)

$ErrorActionPreference = "Stop"
$env:PATH = "$env:USERPROFILE\.cargo\bin;" + $env:PATH
$sw = [System.Diagnostics.Stopwatch]::StartNew()

if ($IncludeClippy) {
    cargo clippy --offline --workspace --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$suites = @(
    @("--lib"),
    @("-p", "rsi-dashboard", "--test", "dashboard_live"),
    @("-p", "rsi-runtime", "--test", "infinite_mode"),
    @("-p", "rsi-runtime", "--test", "arbitrary_goal_rsi"),
    @("-p", "rsi-runtime", "--test", "m1_m2_trust_pilot"),
    @("-p", "rsi-runtime", "--test", "trusted_plane_redteam"),
    @("-p", "rsi-runtime", "--test", "m0_acceptance")
)

foreach ($argsList in $suites) {
    Write-Host ">>> cargo test --offline $($argsList -join ' ')"
    & cargo test --offline @argsList
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$sw.Stop()
Write-Host ("Fast test loop passed in {0:N2}s" -f $sw.Elapsed.TotalSeconds)
