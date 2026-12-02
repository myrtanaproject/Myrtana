# build MyrtanaSetup.exe (stages 1-3). Run from any folder:
#   powershell -ExecutionPolicy Bypass -File build\installer\build_installer.ps1
# Stage 1: PyInstaller folder build -> build\installer\dist\Myrtana\
# Stage 2: Tor Expert files -> dist\Myrtana\tor\, licence texts -> dist\Myrtana\licenses\
# Stage 3: Inno Setup -> build\installer\out\MyrtanaSetup.exe
# Writes build\installer\out\manifest.txt (SHA-256, 16 chars, of every shipped file).
#
# L11: tor.exe and lyrebird.exe are copied only if their SHA-256 equals the reference below.
# verified: GPG-signed sums of Tor 16.0.3 (dist.torproject.org), checked 2026-12-02. They were originally computed from the local copy C:\Tor\expert-16.0.3
# (the files of the previous build, manifest prefixes a6fddb8087ece9e9 / a4db7e0d98079297).
# Checked: the archive hash matches the GPG-signed sums of Tor 16.0.3 (tor-expert-bundle-*.tar.gz), signature verified with the Tor Browser Developers key. For another Tor version pass the new hashes explicitly.
param(
    [string]$TorRoot = 'C:\Tor\expert-16.0.3',
    [string]$VenvDir = (Join-Path $PSScriptRoot '..\..\crypto\v2\.venv'),
    [string]$Iscc = "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    [string]$TorExeSha256 = 'A6FDDB8087ECE9E931B565A7289ED9E4DA593C4D76DB2CE16406884E83DD82B9',       # verified: GPG-signed sums of Tor 16.0.3 (dist.torproject.org), checked 2026-12-02
    [string]$LyrebirdExeSha256 = 'A4DB7E0D98079297231B804DEE9F530FACE815BC1127B19636A158EEF77A417C',  # verified: GPG-signed sums of Tor 16.0.3 (dist.torproject.org), checked 2026-12-02
    [switch]$SkipPyInstaller
)
$ErrorActionPreference = 'Stop'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = (Resolve-Path (Join-Path $Here '..\..')).Path
$Py = Join-Path $VenvDir 'Scripts\python.exe'
$Dist = Join-Path $Here 'dist\Myrtana'
$Out = Join-Path $Here 'out'
$Work = Join-Path $Here 'work'

function Get-Sha16([string]$Path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.Substring(0, 16).ToLower() }
function Assert-Sha256([string]$Path, [string]$Expected, [string]$Name) {
    if ($Expected -notmatch '^[0-9A-Fa-f]{64}$') { throw "$Name`: reference SHA-256 is not set (64 hex chars)" }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash
    if ($actual -ne $Expected.ToUpperInvariant()) { throw "$Name`: SHA-256 mismatch (got $actual, expected $($Expected.ToUpperInvariant()))" }
}

# ---- stage 1
if (-not $SkipPyInstaller) {
    & $Py -B -m PyInstaller --noconfirm --clean --distpath (Join-Path $Here 'dist') --workpath $Work (Join-Path $Here 'myrtana.spec')
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed ($LASTEXITCODE)" }
}
if (-not (Test-Path (Join-Path $Dist 'Myrtana.exe'))) { throw 'dist\Myrtana\Myrtana.exe missing' }

# ---- stage 2: Tor (no VeraCrypt, no tor-gencert, no conjure)
$TorDst = Join-Path $Dist 'tor'
New-Item -ItemType Directory -Force (Join-Path $TorDst 'pluggable_transports') | Out-Null
New-Item -ItemType Directory -Force (Join-Path $TorDst 'data') | Out-Null
# the source is checked before the copy (nothing unverified gets into dist), the copy after it
$TorSrc = Join-Path $TorRoot 'tor\tor.exe'
$LyreSrc = Join-Path $TorRoot 'tor\pluggable_transports\lyrebird.exe'
Assert-Sha256 $TorSrc $TorExeSha256 'tor.exe'
Assert-Sha256 $LyreSrc $LyrebirdExeSha256 'lyrebird.exe'
Copy-Item $TorSrc (Join-Path $TorDst 'tor.exe') -Force
Copy-Item $LyreSrc (Join-Path $TorDst 'pluggable_transports\lyrebird.exe') -Force
Assert-Sha256 (Join-Path $TorDst 'tor.exe') $TorExeSha256 'dist tor.exe'
Assert-Sha256 (Join-Path $TorDst 'pluggable_transports\lyrebird.exe') $LyrebirdExeSha256 'dist lyrebird.exe'
foreach ($f in 'geoip', 'geoip6') { Copy-Item (Join-Path $TorRoot "data\$f") (Join-Path $TorDst "data\$f") -Force }
$ver = & (Join-Path $TorDst 'tor.exe') --version | Select-Object -First 1
if ($ver -notmatch 'Tor version (\d+)\.(\d+)\.(\d+)\.(\d+)') { throw "tor --version failed: $ver" }
$v = [version]("{0}.{1}.{2}.{3}" -f $Matches[1], $Matches[2], $Matches[3], $Matches[4])
if ($v -lt [version]'0.4.9.16') { throw "Tor $v is below the minimum 0.4.9.16" }
Write-Host "Bundled tor: $ver"

# licence texts shipped with the program
$Lic = Join-Path $Dist 'licenses'
New-Item -ItemType Directory -Force $Lic | Out-Null
Copy-Item (Join-Path $Root 'LICENSE') (Join-Path $Lic 'Myrtana-LICENSE-AGPL-3.0.txt') -Force
foreach ($f in 'tor', 'lyrebird', 'openssl', 'libevent', 'zlib') {
    Copy-Item (Join-Path $TorRoot "docs\$f.txt") (Join-Path $Lic "Tor-$f.txt") -Force
}
Copy-Item 'C:\Python314\LICENSE.txt' (Join-Path $Lic 'Python-LICENSE.txt') -Force
Copy-Item (Join-Path $VenvDir 'Lib\site-packages\stem-1.8.2.dist-info\licenses\LICENSE') (Join-Path $Lic 'stem-LICENSE.txt') -Force
# combined third-party licence texts (kept in build\installer, copied next to Myrtana.exe)
$ThirdParty = Join-Path $Here 'THIRD_PARTY_LICENSES.txt'
if (-not (Test-Path $ThirdParty)) { throw 'build\installer\THIRD_PARTY_LICENSES.txt missing' }
Copy-Item $ThirdParty (Join-Path $Dist 'THIRD_PARTY_LICENSES.txt') -Force
# check: the copy in dist is byte-identical to the source
$srcHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $ThirdParty).Hash
$dstHash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Dist 'THIRD_PARTY_LICENSES.txt')).Hash
if ($srcHash -ne $dstHash) { throw 'dist\Myrtana\THIRD_PARTY_LICENSES.txt differs from build\installer\THIRD_PARTY_LICENSES.txt' }

# licence page of the installer: AGPL-3.0 + Tor (BSD-3-Clause), UTF-8 with BOM
New-Item -ItemType Directory -Force $Work | Out-Null
$page = @()
$page += 'Myrtana is free software, licensed under the GNU Affero General Public License v3.0 (AGPL-3.0). The full text follows.'
$page += 'This package also contains Tor and lyrebird (Tor Expert Bundle). Tor is distributed under the 3-clause BSD license; its licence text follows the AGPL text. All licence texts are installed in the "licenses" folder of the program.'
$page += ''
$page += '==============================================================================='
$page += (Get-Content -Raw -Encoding UTF8 (Join-Path $Root 'LICENSE'))
$page += '==============================================================================='
$page += 'TOR (bundled tor.exe) - 3-clause BSD license'
$page += '==============================================================================='
$page += (Get-Content -Raw -Encoding UTF8 (Join-Path $TorRoot 'docs\tor.txt'))
[IO.File]::WriteAllText((Join-Path $Work 'license_page.txt'), ($page -join "`r`n"), (New-Object Text.UTF8Encoding($true)))

# ---- stage 3
New-Item -ItemType Directory -Force $Out | Out-Null
& $Iscc /Qp (Join-Path $Here 'MyrtanaSetup.iss')
if ($LASTEXITCODE -ne 0) { throw "ISCC failed ($LASTEXITCODE)" }

# manifest
$lines = @("# manifest: SHA-256 (16 chars) | size | path relative to dist\Myrtana", "# $ver")
Get-ChildItem $Dist -Recurse -File | Sort-Object FullName | ForEach-Object {
    $lines += "{0} | {1} | {2}" -f (Get-Sha16 $_.FullName), $_.Length, $_.FullName.Substring($Dist.Length + 1)
}
$setup = Join-Path $Out 'MyrtanaSetup.exe'
$lines += "{0} | {1} | ..\..\out\MyrtanaSetup.exe" -f (Get-Sha16 $setup), (Get-Item $setup).Length
[IO.File]::WriteAllLines((Join-Path $Out 'manifest.txt'), $lines, (New-Object Text.UTF8Encoding($false)))
Write-Host "MyrtanaSetup.exe sha16 $(Get-Sha16 $setup) size $((Get-Item $setup).Length)"
