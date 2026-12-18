# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Installs the Windows TAP driver that build_win_tap.ps1 built, and gives its adapter the host address of the test
# link, 10.77.0.1/24. Run it as an administrator, on a machine in test mode:
#
#     pwsh src/ports/host/win_tap/install_win_tap.ps1
#
# The script adds the test certificate to the Root store and to the TrustedPublisher store of the machine. Then
# Windows installs the test-signed package with no prompt. uninstall_win_tap.ps1 removes the driver and the
# certificate.
param(
    [string]$Kit = 'C:\Program Files (x86)\Windows Kits\10',
    [string]$KitVersion = '10.0.26100.0',
    [string]$Address = '10.77.0.1',
    [int]$PrefixLength = 24
)
$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'install_win_tap.ps1 needs an administrator shell'
}
if (-not ((bcdedit /enum '{current}') -match 'testsigning\s+Yes')) {
    throw 'test mode is off: bcdedit /set testsigning on, then restart'
}

$repo = (Resolve-Path "$PSScriptRoot\..\..\..\..").Path
$package = Join-Path $repo 'build\win_tap\package'
foreach ($file in 'pctap.sys', 'pctap.inf', 'pctap.cat', 'pctap_test.cer') {
    if (-not (Test-Path (Join-Path $package $file))) { throw "$file is not in ${package}: run build_win_tap.ps1" }
}
$devcon = "$Kit\Tools\$KitVersion\x64\devcon.exe"

& certutil -f -addstore Root (Join-Path $package 'pctap_test.cer') | Out-Null
if ($LASTEXITCODE -ne 0) { throw "certutil Root failed: $LASTEXITCODE" }
& certutil -f -addstore TrustedPublisher (Join-Path $package 'pctap_test.cer') | Out-Null
if ($LASTEXITCODE -ne 0) { throw "certutil TrustedPublisher failed: $LASTEXITCODE" }

# A device node that exists gets the new package. Else devcon makes the node and installs the package on it.
$exists = [bool]((& $devcon find 'root\pctap') -match 'ProtoCore TAP Adapter')
$verb = if ($exists) { 'update' } else { 'install' }
& $devcon $verb (Join-Path $package 'pctap.inf') 'root\pctap'
if ($LASTEXITCODE -gt 1) { throw "devcon $verb failed: $LASTEXITCODE" }

$adapter = $null
for ($wait = 0; $wait -lt 20 -and $null -eq $adapter; $wait++) {
    $adapter = Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -like 'ProtoCore TAP Adapter*' |
        Select-Object -First 1
    if ($null -eq $adapter) { Start-Sleep -Milliseconds 500 }
}
if ($null -eq $adapter) { throw 'the adapter did not appear' }

# netsh writes the static address to the persistent store and turns DHCP off in one step. The link is down until a
# program opens the control device, and netsh takes the address on a link that is down.
$bits = ('1' * $PrefixLength).PadRight(32, '0')
$mask = (0..3 | ForEach-Object { [Convert]::ToInt32($bits.Substring($_ * 8, 8), 2) }) -join '.'
& netsh interface ipv4 set address name="$($adapter.ifIndex)" source=static address=$Address mask=$mask
if ($LASTEXITCODE -ne 0) { throw "netsh set address failed: $LASTEXITCODE" }
Write-Output "installed: $($adapter.Name) ($($adapter.InterfaceDescription)) at $Address/$PrefixLength"
Write-Output 'the link comes up when a program opens \\.\Global\pctap0'
