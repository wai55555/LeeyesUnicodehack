<#
  Leeyes.exe の LARGE_ADDRESS_AWARE (0x0020) ビットだけを操作するパッチツール。

  - 対象は 32bit PE のみ。フラグ以外のバイトは変更しない（前後で全バイト比較して検証）。
  - 初回実行時に Leeyes.exe.laa-backup と leeyes_laa_patch.txt（元の SHA-256 等）を作る。
  - -Revert でバックアップから復元し、記録した SHA-256 と一致することを検証する。
  - 失敗時はファイルを変更しない（検証で落ちたら書き込まない）。

  使い方:
    powershell -NoProfile -ExecutionPolicy Bypass -File laa_patch.ps1 -Path C:\tool\leeyes\Leeyes.exe
    powershell -NoProfile -ExecutionPolicy Bypass -File laa_patch.ps1 -Path C:\tool\leeyes\Leeyes.exe -Revert
    powershell -NoProfile -ExecutionPolicy Bypass -File laa_patch.ps1 -Path ... -WhatIf
#>
param(
    [Parameter(Mandatory=$true)][string]$Path,
    [switch]$Revert,
    [switch]$WhatIf
)

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$ErrorActionPreference = 'Stop'
$LAA = 0x0020
$backupPath = "$Path.laa-backup"
$manifestPath = Join-Path (Split-Path -Parent (Resolve-Path $Path)) 'leeyes_laa_patch.txt'

function Get-Sha256([string]$file) {
    (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
}

function Read-PeInfo([byte[]]$bytes) {
    if ($bytes.Length -lt 0x40) { throw "ファイルが小さすぎます" }
    if ($bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { throw "MZ シグネチャがありません" }
    $peOff = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOff -le 0 -or ($peOff + 24) -ge $bytes.Length) { throw "e_lfanew が不正です" }
    if ($bytes[$peOff] -ne 0x50 -or $bytes[$peOff+1] -ne 0x45) { throw "PE シグネチャがありません" }
    $machine = [BitConverter]::ToUInt16($bytes, $peOff + 4)
    $charsOff = $peOff + 4 + 18
    $chars = [BitConverter]::ToUInt16($bytes, $charsOff)
    [pscustomobject]@{ PeOffset = $peOff; Machine = $machine; CharsOffset = $charsOff; Characteristics = $chars
                       Is32Bit = ($machine -eq 0x014C); IsLaa = (($chars -band $LAA) -ne 0) }
}

if (-not (Test-Path -LiteralPath $Path)) { throw "対象が見つかりません: $Path" }
$Path = (Resolve-Path -LiteralPath $Path).Path

if ($Revert) {
    if (-not (Test-Path -LiteralPath $backupPath)) { throw "バックアップがありません: $backupPath" }
    $expected = $null
    if (Test-Path -LiteralPath $manifestPath) {
        $line = Select-String -LiteralPath $manifestPath -Pattern '^original_sha256=(\S+)' | Select-Object -First 1
        if ($line) { $expected = $line.Matches[0].Groups[1].Value }
    }
    $restoredHash = Get-Sha256 $backupPath
    if ($expected -and ($restoredHash -ne $expected)) {
        throw "バックアップの SHA-256 が記録と一致しません。復元を中止しました。 backup=$restoredHash expected=$expected"
    }
    if ($WhatIf) { "WhatIf: $backupPath -> $Path (sha256=$restoredHash)"; exit 0 }
    Copy-Item -LiteralPath $backupPath -Destination $Path -Force
    $info = Read-PeInfo ([System.IO.File]::ReadAllBytes($Path))
    "REVERT OK  path=$Path"
    "  sha256=$restoredHash"
    "  LAA=$($info.IsLaa)  (元の状態に戻っています)"
    exit 0
}

$original = [System.IO.File]::ReadAllBytes($Path)
$info = Read-PeInfo $original
if (-not $info.Is32Bit) { throw "32bit PE ではありません (machine=0x$($info.Machine.ToString('X4')))" }

$originalHash = Get-Sha256 $Path
if ($info.IsLaa) {
    "ALREADY PATCHED  path=$Path"
    "  sha256=$originalHash"
    "  Characteristics=0x$($info.Characteristics.ToString('X4')) LAA=true"
    exit 0
}

$patched = [byte[]]$original.Clone()
$newChars = [uint16]($info.Characteristics -bor $LAA)
$newBytes = [BitConverter]::GetBytes($newChars)
$patched[$info.CharsOffset] = $newBytes[0]
$patched[$info.CharsOffset + 1] = $newBytes[1]

# フラグ2バイト以外が完全に一致することを検証してから書き込む。
$diff = 0
for ($i = 0; $i -lt $original.Length; $i++) {
    if ($original[$i] -ne $patched[$i]) {
        if ($i -ne $info.CharsOffset -and $i -ne ($info.CharsOffset + 1)) { $diff++ }
    }
}
if ($diff -ne 0) { throw "フラグ以外の差分が $diff バイトあります。中止しました。" }

"PATCH TARGET  path=$Path"
"  size=$($original.Length)"
"  sha256(before)=$originalHash"
"  Characteristics=0x$($info.Characteristics.ToString('X4')) -> 0x$($newChars.ToString('X4')) (LAA bit 0x0020)"
if ($WhatIf) { "WhatIf: 書き込みません"; exit 0 }

if (-not (Test-Path -LiteralPath $backupPath)) {
    Copy-Item -LiteralPath $Path -Destination $backupPath
}
[System.IO.File]::WriteAllBytes($Path, $patched)

$verify = Read-PeInfo ([System.IO.File]::ReadAllBytes($Path))
if (-not $verify.IsLaa) { throw "書き込み後の検証に失敗しました（LAA ビットが立っていません）" }

$manifest = @(
    "leeyes_laa_patch_v1"
    "target=$Path"
    "original_sha256=$originalHash"
    "original_characteristics=0x$($info.Characteristics.ToString('X4'))"
    "patched_characteristics=0x$($newChars.ToString('X4'))"
    "backup=$backupPath"
    "applied_at=$((Get-Date).ToString('o'))"
)
$manifest | Set-Content -LiteralPath $manifestPath -Encoding ASCII

"PATCH OK"
"  sha256(after) =$(Get-Sha256 $Path)"
"  backup        =$backupPath"
"  manifest      =$manifestPath"
"  revert        =powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Path `"$Path`" -Revert"
