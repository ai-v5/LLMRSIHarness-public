param(
    [switch]$SkipLint
)

$ErrorActionPreference = "Stop"
$env:PATH = "$env:USERPROFILE\.cargo\bin;" + $env:PATH
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if (-not $SkipLint) {
    Write-Host ">>> cargo fmt --all -- --check"
    cargo fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host ">>> cargo clippy --offline --workspace --all-targets -- -D warnings"
    cargo clippy --offline --workspace --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host ">>> Compiling all workspace test binaries (--no-run)"
$prevPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$buildOut = cargo test --offline --workspace --no-run --message-format=json 2>$null
$ErrorActionPreference = $prevPref
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$testExes = @()
foreach ($line in $buildOut) {
    try {
        $obj = $line | ConvertFrom-Json -ErrorAction SilentlyContinue
        if ($obj.reason -eq "compiler-artifact" -and $obj.profile.test -eq $true -and $obj.executable) {
            $testExes += [PSCustomObject]@{
                Name = $obj.target.name
                Kind = ($obj.target.kind -join ",")
                Exe  = $obj.executable
            }
        }
    } catch {}
}

$heavyNames = @("unattended_rsi", "general_rsi", "cli_smoke", "m0_acceptance")
$heavy = $testExes | Where-Object { $heavyNames -contains $_.Name }
$fast = $testExes | Where-Object { $heavyNames -notcontains $_.Name }

$jobs = @()
foreach ($t in $heavy) {
    $jobs += Start-Job -Name $t.Name -ScriptBlock {
        param($exePath, $root)
        Set-Location $root
        $out = & $exePath 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw "FAILED ($LASTEXITCODE):`n$out" }
        $out
    } -ArgumentList $t.Exe, $repoRoot
}

$jobs += Start-Job -Name "fast_suites" -ScriptBlock {
    param($list, $root)
    Set-Location $root
    foreach ($t in $list) {
        $out = & $t.Exe 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw "FAILED $($t.Name) ($LASTEXITCODE):`n$out" }
    }
    "All $($list.Count) fast test binaries passed."
} -ArgumentList $fast, $repoRoot

Write-Host ">>> Running $($heavy.Count) heavy binaries + $($fast.Count) fast binaries in parallel (0 Cargo lock contention)..."
$failed = $false
foreach ($j in $jobs) {
    Wait-Job $j | Out-Null
    $res = Receive-Job $j -ErrorAction Continue
    if ($j.State -ne "Completed") {
        Write-Host "FAILED [$($j.Name)]:" -ForegroundColor Red
        Write-Host $res
        $failed = $true
    } else {
        Write-Host "PASSED [$($j.Name)]" -ForegroundColor Green
    }
    Remove-Job $j -Force
}

$sw.Stop()
if ($failed) {
    Write-Host ("Full parallel test suite FAILED in {0:N2}s" -f $sw.Elapsed.TotalSeconds) -ForegroundColor Red
    exit 1
}
Write-Host ("Full parallel test suite PASSED in {0:N2}s" -f $sw.Elapsed.TotalSeconds) -ForegroundColor Green
