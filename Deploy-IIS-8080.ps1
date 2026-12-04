#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Deploys the published .NET 10 OpensshUI web application to local IIS on Port 8080.
#>
[CmdletBinding()]
param(
    [int]$Port = 8080,
    [string]$SiteName = "OpensshUI",
    [string]$AppPoolName = "OpensshUIPool",
    [string]$TargetPath = ""
)

$ErrorActionPreference = "Stop"

$SourcePath = Join-Path $PSScriptRoot "publish"
if (-not (Test-Path (Join-Path $SourcePath "OpensshUI.dll"))) {
    Write-Error "Published files not found at '$SourcePath'. Run 'dotnet publish OpensshUI.csproj -c Release -o .\publish' first."
    exit 1
}

if ([string]::IsNullOrWhiteSpace($TargetPath)) {
    $TargetPath = if (Test-Path "D:\") { "D:\inetpub\OpensshUI" } else { "C:\inetpub\OpensshUI" }
}

Write-Host "=== OpensshUI IIS Deployment (.NET 10 / Port $Port) ===" -ForegroundColor Cyan

# 1. Verify IIS & ASP.NET Core Module v2
$w3svc = Get-Service -Name "W3SVC" -ErrorAction SilentlyContinue
if (-not $w3svc) {
    Write-Error "IIS (W3SVC) is not installed on this machine."
    exit 1
}
if ($w3svc.Status -ne "Running") {
    Write-Host "[1/6] Starting W3SVC..." -ForegroundColor Yellow
    Start-Service -Name "W3SVC"
}

$ancmPaths = @(
    "C:\Program Files\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll",
    "$env:SystemRoot\system32\inetsrv\aspnetcorev2.dll"
)
if (-not ($ancmPaths | Where-Object { Test-Path $_ })) {
    Write-Error "ASP.NET Core Module v2 (aspnetcorev2.dll) was not found. Please install .NET 10 Hosting Bundle and restart IIS."
    exit 1
}
Write-Host "[1/6] IIS & ASP.NET Core Module v2 verified." -ForegroundColor Green

Import-Module WebAdministration

# 2. Stop existing AppPool before copying files (avoid DLL locks)
if (Test-Path "IIS:\AppPools\$AppPoolName") {
    $poolState = (Get-WebAppPoolState -Name $AppPoolName).Value
    if ($poolState -ne "Stopped") {
        Write-Host "[2/6] Stopping existing AppPool '$AppPoolName'..." -ForegroundColor Yellow
        Stop-WebAppPool -Name $AppPoolName
        Start-Sleep -Seconds 2
    }
}

# 3. Copy published files while preserving existing app_data/
Write-Host "[3/6] Deploying files to '$TargetPath' (preserving app_data)..." -ForegroundColor Yellow
New-Item -ItemType Directory -Path $TargetPath -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $TargetPath "app_data") -Force | Out-Null

& robocopy $SourcePath $TargetPath /E /XD app_data /NFL /NDL /NJH /NJS | Out-Null
if ($LASTEXITCODE -ge 8) {
    Write-Error "robocopy failed with exit code $LASTEXITCODE."
    exit 1
}

# 4. Configure Application Pool
Write-Host "[4/6] Configuring Application Pool '$AppPoolName'..." -ForegroundColor Yellow
if (-not (Test-Path "IIS:\AppPools\$AppPoolName")) {
    New-WebAppPool -Name $AppPoolName | Out-Null
}
Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name managedRuntimeVersion -Value ""
Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name processModel.identityType -Value "LocalSystem"
Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name processModel.idleTimeout -Value ([TimeSpan]::Zero)
Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name recycling.periodicRestart.time -Value ([TimeSpan]::Zero)
Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name processModel.loadUserProfile -Value $true

# 5. Create/Update Website on target port
Write-Host "[5/6] Configuring Website '$SiteName' on HTTP Port $Port..." -ForegroundColor Yellow
if (Test-Path "IIS:\Sites\$SiteName") {
    Remove-Website -Name $SiteName
}
New-Website -Name $SiteName -Port $Port -PhysicalPath $TargetPath -ApplicationPool $AppPoolName -Force | Out-Null

# Set NTFS permissions & Firewall rule
& icacls $TargetPath /grant "SYSTEM:(OI)(CI)F" /grant "Administrators:(OI)(CI)F" /T | Out-Null
$appDataPath = Join-Path $TargetPath "app_data"
& icacls $appDataPath /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" /grant:r "Administrators:(OI)(CI)F" /T | Out-Null

$fwRuleName = "OpensshUI-HTTP-$Port"
if (-not (Get-NetFirewallRule -Name $fwRuleName -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name $fwRuleName -DisplayName "OpensshUI Web Console ($Port)" -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort $Port | Out-Null
}

# 6. Start AppPool & Website and probe URL
Write-Host "[6/6] Starting '$SiteName' and verifying HTTP response..." -ForegroundColor Yellow
if ((Get-WebAppPoolState -Name $AppPoolName).Value -ne "Started") {
    Start-WebAppPool -Name $AppPoolName
}
Start-Website -Name $SiteName

$url = "http://localhost:$Port/"
$ok = $false
for ($i = 0; $i -lt 15; $i++) {
    try {
        $resp = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 3
        if ($resp.StatusCode -eq 200) {
            $ok = $true
            break
        }
    } catch {
        Start-Sleep -Milliseconds 500
    }
}

if ($ok) {
    Write-Host "`nSUCCESS: OpensshUI is running on IIS at $url (HTTP 200 OK)" -ForegroundColor Green
} else {
    Write-Warning "Website created and started, but probe to $url did not return 200 within 7.5s. Check Event Viewer or stdout logs."
}
