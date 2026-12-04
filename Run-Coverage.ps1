param(
    [double]$MinOverallPct = 62.0,
    [double]$MinServicesPct = 75.0,
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$env:DOTNET_CLI_TELEMETRY_OPTOUT = "1"

Write-Host "=== OpensshUI Regression & Coverage Gate ===" -ForegroundColor Cyan

$testArgs = @("test", "OpensshUI.Tests\OpensshUI.Tests.csproj", "--no-restore", "--collect:XPlat Code Coverage")
if ($SkipBuild) {
    $testArgs += "--no-build"
}

& dotnet @testArgs
if ($LASTEXITCODE -ne 0) {
    Write-Host "FAIL: Unit/Integration tests failed!" -ForegroundColor Red
    exit $LASTEXITCODE
}

$covFile = Get-ChildItem -Path "OpensshUI.Tests\TestResults" -Recurse -Filter "coverage.cobertura.xml" |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1

if (-not $covFile) {
    Write-Host "FAIL: coverage.cobertura.xml not found." -ForegroundColor Red
    exit 1
}

[xml]$xml = Get-Content $covFile.FullName
$overallLinePct = [math]::Round([double]$xml.coverage.'line-rate' * 100, 2)
$overallBranchPct = [math]::Round([double]$xml.coverage.'branch-rate' * 100, 2)

$classes = $xml.coverage.packages.package.classes.class
$byFile = $classes | Group-Object { $_.filename -replace '.*\\OpensshUI\\', '' } | ForEach-Object {
    $lines = $_.Group.lines.line
    $total = @($lines).Count
    $covered = @($lines | Where-Object { [int]$_.hits -gt 0 }).Count
    $pct = if ($total -gt 0) { [math]::Round($covered / $total * 100, 1) } else { 0.0 }
    $layer = if ($_.Name -like "Services\*") { "Services" }
             elseif ($_.Name -like "Components\*") { "Components" }
             elseif ($_.Name -like "Data\*") { "Data" }
             elseif ($_.Name -like "Models\*") { "Models" }
             else { "Host/Program" }
    [PSCustomObject]@{
        Layer   = $layer
        File    = $_.Name
        Covered = $covered
        Total   = $total
        LinePct = $pct
    }
}

$byLayer = $byFile | Group-Object Layer | ForEach-Object {
    $covSum = ($_.Group | Measure-Object Covered -Sum).Sum
    $totSum = ($_.Group | Measure-Object Total -Sum).Sum
    $pct = if ($totSum -gt 0) { [math]::Round($covSum / $totSum * 100, 2) } else { 0.0 }
    [PSCustomObject]@{
        Layer   = $_.Name
        Covered = $covSum
        Total   = $totSum
        LinePct = $pct
    }
}

Write-Host ""
Write-Host "Overall Line Coverage : $overallLinePct% (Target >= $MinOverallPct%)" -ForegroundColor $(if ($overallLinePct -ge $MinOverallPct) { "Green" } else { "Yellow" })
Write-Host "Overall Branch Coverage: $overallBranchPct%" -ForegroundColor Cyan
Write-Host ""
Write-Host "--- Coverage By Layer ---" -ForegroundColor Cyan
$byLayer | Sort-Object Layer | Format-Table -AutoSize

$servicesRow = $byLayer | Where-Object { $_.Layer -eq "Services" }
$servicesPct = if ($servicesRow) { $servicesRow.LinePct } else { 0.0 }

$failedGate = $false
if ($overallLinePct -lt $MinOverallPct) {
    Write-Host "WARNING: Overall line coverage ($overallLinePct%) is below target ($MinOverallPct%)." -ForegroundColor Red
    $failedGate = $true
}
if ($servicesPct -lt $MinServicesPct) {
    Write-Host "WARNING: Services line coverage ($servicesPct%) is below target ($MinServicesPct%)." -ForegroundColor Red
    $failedGate = $true
}

if ($failedGate) {
    exit 2
}

Write-Host "PASS: All tests passed and coverage meets all regression thresholds!" -ForegroundColor Green
exit 0
