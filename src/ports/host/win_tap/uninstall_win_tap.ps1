# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Removes what install_win_tap.ps1 added: the device node of the adapter and the package in the driver store. It
# also removes the test certificate from the Root store and the TrustedPublisher store. Run it as an administrator:
#
#     pwsh src/ports/host/win_tap/uninstall_win_tap.ps1
param(
    [string]$Kit = 'C:\Program Files (x86)\Windows Kits\10',
    [string]$KitVersion = '10.0.26100.0'
)
$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'uninstall_win_tap.ps1 needs an administrator shell'
}
$devcon = "$Kit\Tools\$KitVersion\x64\devcon.exe"

& $devcon remove 'root\pctap'
foreach ($driver in Get-WindowsDriver -Online | Where-Object OriginalFileName -like '*\pctap.inf') {
    & pnputil /delete-driver $driver.Driver /uninstall /force
}
foreach ($store in 'Root', 'TrustedPublisher') {
    & certutil -delstore $store 'ProtoCore TAP Test' | Out-Null
}
Write-Output 'removed the ProtoCore TAP driver and its test certificate'
