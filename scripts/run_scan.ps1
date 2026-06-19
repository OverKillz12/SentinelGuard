param(
    [string]$Output = "reports/latest-report.json",
    [string]$Baseline = ""
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot
$env:PYTHONPATH = Join-Path $ProjectRoot "src"

if ($Baseline) {
    python -m sentinelguard scan --baseline $Baseline --output $Output
} else {
    python -m sentinelguard scan --output $Output
}

python -m sentinelguard summary $Output
