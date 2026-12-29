# ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Builds the Windows TAP driver into build/win_tap/package: pctap.sys, pctap.inf and pctap.cat, each signed with a
# test certificate. The certificate stays in build/win_tap as a file. This script writes nothing to a certificate
# store. A machine in test mode loads the driver after install_win_tap.ps1 trusts the certificate.
#
#     pwsh src/ports/host/win_tap/build_win_tap.ps1
#
# The script needs the MSVC x64 tools, the Windows Driver Kit for Windows 10 or later, and openssl. The tool vswhere
# finds the default MSVC toolset of the newest Visual Studio that has the x64 tools. The newest version of the kit
# that has the kernel headers (km\ndis.h) is the version of the build. Set the three variables below to build with
# other versions.
param(
    [string]$Msvc = '',
    [string]$Kit = 'C:\Program Files (x86)\Windows Kits\10',
    [string]$KitVersion = ''
)
$ErrorActionPreference = 'Stop'

if ($KitVersion -eq '') {
    $versions = @(Get-ChildItem "$Kit\Include" -Directory -ErrorAction SilentlyContinue)
    $kernel = $versions | Where-Object { Test-Path "$($_.FullName)\km\ndis.h" } |
        Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
    if (-not $kernel) {
        throw "no version under $Kit\Include has km\ndis.h (found: $($versions.Name -join ', ')): set -KitVersion"
    }
    $KitVersion = $kernel.Name
}
Write-Output "kit $KitVersion"

if ($Msvc -eq '') {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    $studio = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
        -property installationPath
    if (-not $studio) { throw 'vswhere found no Visual Studio with the MSVC x64 tools: set -Msvc' }
    $toolset = (Get-Content "$studio\VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt").Trim()
    $Msvc = "$studio\VC\Tools\MSVC\$toolset"
}

$repo = (Resolve-Path "$PSScriptRoot\..\..\..\..").Path
$out = Join-Path $repo 'build\win_tap'
$package = Join-Path $out 'package'
New-Item -ItemType Directory -Force $out, $package | Out-Null

$cl = "$Msvc\bin\Hostx64\x64\cl.exe"
$link = "$Msvc\bin\Hostx64\x64\link.exe"
$bin = "$Kit\bin\$KitVersion"
# The headers of the kit and of the compiler are external. Thus /W4 /WX holds the code of the project alone, and the
# clashes of the kernel CRT with vcruntime.h stay out of the build.
$include = @(
    '/external:W0',
    "/external:I$Kit\Include\$KitVersion\km\crt",
    "/external:I$Kit\Include\$KitVersion\km",
    "/external:I$Kit\Include\$KitVersion\shared",
    "/external:I$Msvc\include",
    "/I$repo\src",
    "/I$repo"
)
$define = @(
    '/D_AMD64_', '/DAMD64', '/D_WIN64', '/DNTDDI_VERSION=0x0A000000', '/D_WIN32_WINNT=0x0A00', '/DWINVER=0x0A00',
    '/DNDIS_MINIPORT_DRIVER=1', '/DNDIS630_MINIPORT=1'
)
# The three MMgr sources come from the submodule under deps/. The shims of src/ give the driver their headers.
$sources = @(
    "$repo\src\ports\host\win_tap\win_tap_driver.c",
    "$repo\deps\MMgr\src\memoria_operor\memoria_operor.c",
    "$repo\deps\MMgr\src\proximus_operor\proximus_operor.c",
    "$repo\deps\MMgr\src\verbum_scrutor\verbum_scrutor.c"
)
# C4324 reports the padding of a structure to its alignment. The turnstiles give each lane a cache line of its own,
# and that padding is their layout. Thus /wd4324 stays. C4310 reports a cast that cuts a constant. An assert of
# embedded_types casts 0x100 to an octet, and thus proves its width. Thus /wd4310 stays.
#
# C4127 reports a condition that is constant. MMgr tests the width of a vector with such a condition, and the compiler
# takes the part for other widths out. Thus /wd4127 stays.
& $cl /nologo /c /kernel /std:c11 /W4 /WX /wd4324 /wd4310 /wd4127 /O2 /GS /Gy /Zi /Zc:wchar_t "/Fd$out\pctap.pdb" "/Fo$out\\" `
    $define $include $sources
if ($LASTEXITCODE -ne 0) { throw "cl failed: $LASTEXITCODE" }

$objects = $sources | ForEach-Object { Join-Path $out ([IO.Path]::GetFileNameWithoutExtension($_) + '.obj') }
$libs = "$Kit\Lib\$KitVersion\km\x64"
& $link /nologo /DRIVER /SUBSYSTEM:NATIVE,10.00 /ENTRY:GsDriverEntry /NODEFAULTLIB /MACHINE:X64 /RELEASE `
    /OPT:REF /OPT:ICF /DEBUG "/PDB:$out\pctap.pdb" "/OUT:$package\pctap.sys" $objects `
    "$libs\ndis.lib" "$libs\ntoskrnl.lib" "$libs\hal.lib" "$libs\BufferOverflowFastFailK.lib"
if ($LASTEXITCODE -ne 0) { throw "link failed: $LASTEXITCODE" }

Copy-Item "$PSScriptRoot\pctap.inf" "$package\pctap.inf" -Force
& "$bin\x64\stampinf.exe" -f "$package\pctap.inf" -d '*' -a amd64 -v '1.0.0.0'
if ($LASTEXITCODE -ne 0) { throw "stampinf failed: $LASTEXITCODE" }
& "$bin\x86\Inf2Cat.exe" "/driver:$package" /os:10_X64 /uselocaltime
if ($LASTEXITCODE -ne 0) { throw "Inf2Cat failed: $LASTEXITCODE" }

# The test certificate: a key and a self-signed certificate for code signing, in files under build/win_tap.
$pfx = Join-Path $out 'pctap_test.pfx'
$cer = Join-Path $out 'pctap_test.cer'
if (-not (Test-Path $pfx)) {
    $key = Join-Path $out 'pctap_test.key'
    $pem = Join-Path $out 'pctap_test.pem'
    # The config of one openssl build can name a path that does not exist on this machine. Thus the script gives it
    # one of its own.
    $config = Join-Path $out 'pctap_test.cnf'
    Set-Content -Path $config -Encoding ascii -Value @(
        '[req]', 'distinguished_name = name', 'x509_extensions = signer', 'prompt = no',
        '[name]', 'CN = ProtoCore TAP Test',
        '[signer]', 'basicConstraints = critical,CA:FALSE', 'keyUsage = critical,digitalSignature',
        'extendedKeyUsage = codeSigning', 'subjectKeyIdentifier = hash'
    )
    $env:OPENSSL_CONF = $config
    & openssl req -x509 -config $config -newkey rsa:3072 -sha256 -nodes -days 3650 -keyout $key -out $pem
    if ($LASTEXITCODE -ne 0) { throw "openssl req failed: $LASTEXITCODE" }
    & openssl pkcs12 -export -out $pfx -inkey $key -in $pem -passout pass:
    if ($LASTEXITCODE -ne 0) { throw "openssl pkcs12 failed: $LASTEXITCODE" }
    & openssl x509 -in $pem -outform der -out $cer
    if ($LASTEXITCODE -ne 0) { throw "openssl x509 failed: $LASTEXITCODE" }
}
& "$bin\x64\signtool.exe" sign /fd SHA256 /f $pfx /p '' "$package\pctap.sys" "$package\pctap.cat"
if ($LASTEXITCODE -ne 0) { throw "signtool failed: $LASTEXITCODE" }
Copy-Item $cer "$package\pctap_test.cer" -Force
Write-Output "built $package"
