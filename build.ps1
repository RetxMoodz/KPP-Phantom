<#
.SYNOPSIS
    Builds KPP-Phantom: WDK kernel driver (build\KppPhantom.sys) and the
    Rust user-mode client (build\kpp-cli.exe).

.DESCRIPTION
    Does not require Visual Studio MSBuild or vcvars: locates cl.exe/link.exe
    under the MSVC toolchain, selects the newest WDK 10 version with kernel
    headers and libraries, sets INCLUDE/LIB/PATH for the build, then invokes
    cargo for the CLI. Run from an ordinary PowerShell prompt.
#>
[CmdletBinding()]
param(
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$buildDir = Join-Path $root 'build'
$objDir = Join-Path $buildDir 'obj'
New-Item -ItemType Directory -Force -Path $buildDir, $objDir | Out-Null

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [string[]]$Arguments = @()
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Exe @Arguments 2>&1 | ForEach-Object { Write-Host $_ }
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prev
    }
    if ($code -ne 0) {
        throw "command failed (exit $code): $Exe"
    }
}

function Find-MsvcTools {
    $candidates = @()
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $vswhere) {
        $installations = & $vswhere -all -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        foreach ($installation in $installations) {
            $candidates += Join-Path $installation 'VC\Tools\MSVC'
        }
    }
    $candidates += 'C:\BuildTools\VC\Tools\MSVC'
    $candidates += (Join-Path $env:ProgramFiles 'Microsoft Visual Studio\2022\*\VC\Tools\MSVC')
    $candidates += (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\2022\*\VC\Tools\MSVC')

    $best = $null
    $bestVersion = [version]'0.0'
    foreach ($pattern in $candidates) {
        if (-not (Test-Path $pattern)) { continue }
        foreach ($toolsDir in (Get-ChildItem -Path $pattern -Directory -ErrorAction SilentlyContinue)) {
            $cl = Join-Path $toolsDir.FullName 'bin\Hostx64\x64\cl.exe'
            $link = Join-Path $toolsDir.FullName 'bin\Hostx64\x64\link.exe'
            $include = Join-Path $toolsDir.FullName 'include'
            $lib = Join-Path $toolsDir.FullName 'lib\x64'
            if ((Test-Path $cl) -and (Test-Path $link) -and (Test-Path $include) -and (Test-Path $lib)) {
                $version = $null
                if ([version]::TryParse($toolsDir.Name, [ref]$version) -and $version -gt $bestVersion) {
                    $bestVersion = $version
                    $best = @{
                        ToolsDir = $toolsDir.FullName
                        Cl       = $cl
                        Link     = $link
                        BinDir   = (Split-Path $cl -Parent)
                        Include  = $include
                        Lib      = $lib
                    }
                }
            }
        }
    }
    if ($null -eq $best) {
        throw 'MSVC x64 build tools (cl.exe/link.exe/include/lib) not found. Install the C++ build tools workload.'
    }
    return $best
}

function Find-Wdk {
    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
    if (-not (Test-Path $kitsRoot)) { throw "Windows Kits 10 not found at $kitsRoot" }

    $versions = Get-ChildItem (Join-Path $kitsRoot 'Include') -Directory -ErrorAction SilentlyContinue |
        Where-Object {
            (Test-Path (Join-Path $_.FullName 'km\ntddk.h')) -and
            (Test-Path (Join-Path $_.FullName 'km\wdmsec.h')) -and
            (Test-Path (Join-Path $kitsRoot "Lib\$($_.Name)\km\x64\ntoskrnl.lib")) -and
            (Test-Path (Join-Path $kitsRoot "Lib\$($_.Name)\km\x64\wdmsec.lib"))
        } |
        Sort-Object { try { [version]$_.Name } catch { [version]'0.0' } } -Descending

    if (-not $versions) { throw 'No WDK 10 version with kernel headers and libraries found under Windows Kits\10.' }
    $version = $versions[0].Name
    $includeRoot = Join-Path $kitsRoot "Include\$version"
    $libRoot = Join-Path $kitsRoot "Lib\$version"
    return @{
        Version    = $version
        KmInclude  = Join-Path $includeRoot 'km'
        KmCrt      = Join-Path $includeRoot 'km\crt'
        Shared     = Join-Path $includeRoot 'shared'
        UmLib      = Join-Path $libRoot 'um\x64'
        UcrtLib    = Join-Path $libRoot 'ucrt\x64'
        KmLib      = Join-Path $libRoot 'km\x64'
        SignTool   = (Join-Path $kitsRoot "Bin\$version\x64\signtool.exe")
    }
}

function Find-Cargo {
    $cmd = Get-Command cargo.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $default = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
    if (Test-Path $default) { return $default }
    throw 'cargo.exe not found. Install the Rust toolchain (x86_64-pc-windows-msvc).'
}

$msvc = Find-MsvcTools
$wdk = Find-Wdk
$cargo = Find-Cargo
$optFlag = if ($Configuration -ieq 'Debug') { '/Od' } else { '/O2' }

Write-Host "MSVC          : $($msvc.ToolsDir)"
Write-Host "WDK           : $($wdk.Version)"
Write-Host "cargo         : $cargo"
Write-Host "configuration : $Configuration"

# ---------------------------------------------------------------------------
# 1. Kernel driver (WDM, no CRT, /GS- like the standard WDK build)
# ---------------------------------------------------------------------------
$driverSources = @('driver.c', 'resolve.c', 'callbacks.c', 'hide.c', 'guard.c')
$driverObjects = @()
$clFlags = @(
    '/nologo', '/c', '/GS-', '/Gm-', '/Gy', '/Oi', $optFlag, '/W4', '/WX',
    '/D_AMD64_', '/DAMD64', '/D_WIN64', '/D_KERNEL_MODE',
    '/DNTDDI_VERSION=0x0A00000C', '/D_WIN32_WINNT=0x0A00',
    '/DUNICODE', '/D_UNICODE'
)

$savedInclude = $env:INCLUDE
$savedLib = $env:LIB
$savedPath = $env:PATH
try {
    $env:INCLUDE = "$($msvc.Include);$($wdk.KmInclude);$($wdk.KmCrt);$($wdk.Shared)"
    $env:LIB = $wdk.KmLib
    $env:PATH = "$($msvc.BinDir);$env:PATH"

    foreach ($source in $driverSources) {
        $objName = [System.IO.Path]::ChangeExtension($source, '.obj')
        $objPath = Join-Path $objDir $objName
        $driverObjects += $objPath
        Invoke-Native -Exe $msvc.Cl -Arguments (@($clFlags) + @("/Fo$objPath", (Join-Path $root "driver\$source")))
    }

    $sysPath = Join-Path $buildDir 'KppPhantom.sys'
    $pdbPath = Join-Path $buildDir 'KppPhantom.pdb'
    $linkArgs = @(
        '/nologo', '/DRIVER', '/SUBSYSTEM:NATIVE', '/ENTRY:DriverEntry', '/NODEFAULTLIB',
        '/DEBUG', "/PDB:$pdbPath", "/OUT:$sysPath"
    ) + $driverObjects + @('ntoskrnl.lib', 'wdmsec.lib', 'BufferOverflowK.lib', 'libcntpr.lib')
    Invoke-Native -Exe $msvc.Link -Arguments $linkArgs
}
finally {
    $env:INCLUDE = $savedInclude
    $env:LIB = $savedLib
    $env:PATH = $savedPath
}

# ---------------------------------------------------------------------------
# 2. Rust diagnostic client (zero external crates)
# ---------------------------------------------------------------------------
try {
    # rustc's MSVC linker needs the user-mode SDK + UCRT libs on LIB.
    $env:LIB = "$($msvc.Lib);$($wdk.UmLib);$($wdk.UcrtLib)"
    $env:PATH = "$($msvc.BinDir);$env:PATH"
    Invoke-Native -Exe $cargo -Arguments @('build', '--release', '--manifest-path', (Join-Path $root 'cli\Cargo.toml'), '--target-dir', (Join-Path $root 'cli\target'))
}
finally {
    $env:LIB = $savedLib
    $env:PATH = $savedPath
}

Copy-Item -Force (Join-Path $root 'cli\target\release\kpp-cli.exe') (Join-Path $buildDir 'kpp-cli.exe')

Write-Host ''
Write-Host 'Build complete:'
Get-ChildItem $buildDir -File | Where-Object { $_.Extension -in '.sys', '.exe' } |
    ForEach-Object { Write-Host ("  {0}  ({1} bytes)" -f $_.FullName, $_.Length) }
