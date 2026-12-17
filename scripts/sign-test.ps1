<#
.SYNOPSIS
    Creates a self-signed code-signing certificate and test-signs
    build\KppPhantom.sys (test-signing VM only).

.DESCRIPTION
    Typical flow on a throwaway test VM:
        .\scripts\sign-test.ps1 -CreateCert -InstallTrust
        bcdedit /set testsigning on
        (reboot)
        .\build\kpp-cli.exe install .\build\KppPhantom.sys

    -CreateCert   always creates a fresh certificate + PFX under build\
    -InstallTrust adds the certificate to LocalMachine\Root and
                  LocalMachine\TrustedPublisher (requires elevation)
    Without either switch the script reuses build\kpp-phantom-test.pfx.
#>
[CmdletBinding()]
param(
    [string]$SysPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'build\KppPhantom.sys'),
    [string]$Subject = 'CN=KPP-Phantom Test Signing',
    [string]$PfxPath,
    [string]$PfxPassword = 'kpp-phantom',
    [switch]$CreateCert,
    [switch]$InstallTrust
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$buildDir = Join-Path $root 'build'
if (-not $PfxPath) { $PfxPath = Join-Path $buildDir 'kpp-phantom-test.pfx' }
$cerPath = [System.IO.Path]::ChangeExtension($PfxPath, '.cer')

if (-not (Test-Path $SysPath)) { throw "driver image not found: $SysPath (run build.ps1 first)" }

$signtool = Get-ChildItem (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Bin') -Directory -ErrorAction SilentlyContinue |
    Sort-Object { try { [version]$_.Name } catch { [version]'0.0' } } -Descending |
    ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
    Where-Object { Test-Path $_ } |
    Select-Object -First 1
if (-not $signtool) { throw 'signtool.exe not found under Windows Kits\10\Bin' }

if ($CreateCert) {
    New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -CertStoreLocation 'Cert:\CurrentUser\My' `
        -KeyExportPolicy Exportable `
        -KeyUsage DigitalSignature `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3') `
        -NotAfter (Get-Date).AddYears(3)
    $secure = ConvertTo-SecureString -String $PfxPassword -Force -AsPlainText
    Export-PfxCertificate -Cert $cert -FilePath $PfxPath -Password $secure | Out-Null
    Export-Certificate -Cert $cert -FilePath $cerPath | Out-Null
    Write-Host "created certificate $($cert.Thumbprint)"
    Write-Host "  PFX : $PfxPath"
    Write-Host "  CER : $cerPath"
}

if (-not (Test-Path $PfxPath)) {
    throw "PFX not found at $PfxPath - re-run with -CreateCert"
}

Write-Host "signing $SysPath"
& $signtool sign /fd sha256 /f $PfxPath /p $PfxPassword $SysPath
if ($LASTEXITCODE -ne 0) { throw "signtool sign failed (exit $LASTEXITCODE)" }

if ($InstallTrust) {
    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw '-InstallTrust requires an elevated PowerShell session' }
    if (-not (Test-Path $cerPath)) { throw "CER not found at $cerPath - re-run with -CreateCert" }
    Import-Certificate -FilePath $cerPath -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
    Import-Certificate -FilePath $cerPath -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' | Out-Null
    Write-Host 'certificate installed into LocalMachine Root and TrustedPublisher'
    & $signtool verify /pa /v $SysPath
    if ($LASTEXITCODE -ne 0) { throw "signtool verify failed (exit $LASTEXITCODE)" }
}

Write-Host ''
Write-Host 'Test-signing checklist (throwaway VM only):'
Write-Host '  1. bcdedit /set testsigning on'
Write-Host '  2. reboot'
Write-Host "  3. (elevated) .\build\kpp-cli.exe install `"$SysPath`""
