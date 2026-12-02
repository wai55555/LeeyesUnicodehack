<#
  ※一般の利用者向けには laa_patch/src の LeeyesLAA.exe（ダブルクリックで使える版）を
    配布しています。このスクリプトは自動化・保守向けの同等実装です。

  Leeyes.exe の LARGE_ADDRESS_AWARE (0x0020) ビットだけを操作するパッチツール。

  用途: 32bit の Leeyes が使えるユーザーモードアドレス空間を約 2GB -> 約 4GB にする。
        （メモリ使用量そのものは減らない。上限が約2倍になるだけ）

  安全策:
   - 対象が 32bit PE (Machine=0x014C, Optional Header Magic=0x10B) であることを検証する。
   - 変更するのは IMAGE_FILE_HEADER.Characteristics の 2 バイトのみ。
     書き込み前に「フラグ以外の全バイトが一致する」ことを確認する。
   - 一時ファイルへ書いて読み直しで検証したうえで、File.Replace でアトミックに置換する
     （置換前のファイルは Leeyes.exe.laa-backup として残る）。
   - 置換後に対象を読み直し、LAA ビット・全バイト・SHA-256 を再検証する。
     検証に失敗した場合はバックアップから自動復元する。
   - leeyes_laa_patch.txt に「元/適用後」の SHA-256 と Characteristics を記録する。
   - -Revert はマニフェストとバックアップの SHA-256 を照合し、現在の対象が
     「このツールでパッチしたファイル」であることを確認してから復元する。
   - 実行中の Leeyes.exe は置換できない（File.Replace が失敗する）。終了してから実行する。

  使い方:
    powershell -NoProfile -ExecutionPolicy Bypass -File laa_patch.ps1 -Path C:\tool\leeyes\Leeyes.exe -WhatIf
    powershell -NoProfile -ExecutionPolicy Bypass -File laa_patch.ps1 -Path C:\tool\leeyes\Leeyes.exe
    powershell -NoProfile -ExecutionPolicy Bypass -File laa_patch.ps1 -Path C:\tool\leeyes\Leeyes.exe -Revert
#>
param(
    [Parameter(Mandatory=$true)][string]$Path,
    [switch]$Revert,
    [switch]$WhatIf,
    [switch]$Force
)

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$ErrorActionPreference = 'Stop'

$ToolVersion   = 'leeyes_laa_patch_v2'
$LaaBit        = 0x0020
$MachineI386   = 0x014C
$MagicPe32     = 0x010B
$HashAlgorithm = 'SHA256'

function Get-FileSha256([string]$file) {
    (Get-FileHash -LiteralPath $file -Algorithm $HashAlgorithm).Hash.ToUpperInvariant()
}

function Read-PeInfo([byte[]]$bytes) {
    if ($null -eq $bytes -or $bytes.Length -lt 0x40) { throw 'ファイルが小さすぎます（PE ではありません）' }
    if ($bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { throw 'MZ シグネチャがありません' }
    $peOff = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOff -lt 0x40 -or ($peOff + 24) -gt $bytes.Length) { throw "e_lfanew が不正です ($peOff)" }
    if ($bytes[$peOff] -ne 0x50 -or $bytes[$peOff+1] -ne 0x45 -or
        $bytes[$peOff+2] -ne 0x00 -or $bytes[$peOff+3] -ne 0x00) {
        throw 'PE シグネチャ (PE\0\0) がありません'
    }
    $machine   = [BitConverter]::ToUInt16($bytes, $peOff + 4)
    $sectionCount = [BitConverter]::ToUInt16($bytes, $peOff + 6)
    $optSize   = [BitConverter]::ToUInt16($bytes, $peOff + 20)
    $charsOff  = $peOff + 4 + 18
    $chars     = [BitConverter]::ToUInt16($bytes, $charsOff)
    if ($optSize -lt 2) { throw 'Optional Header がありません' }
    $magic = [BitConverter]::ToUInt16($bytes, $peOff + 24)
    [pscustomobject]@{
        PeOffset        = $peOff
        Machine         = $machine
        SectionCount    = $sectionCount
        Magic           = $magic
        CharsOffset     = $charsOff
        Characteristics = $chars
        Is32Bit         = ($machine -eq $MachineI386)
        IsPe32          = ($magic -eq $MagicPe32)
        IsLaa           = (($chars -band $LaaBit) -ne 0)
    }
}

function Read-Manifest([string]$file) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return $null }
    $map = @{}
    foreach ($line in Get-Content -LiteralPath $file -Encoding UTF8) {
        if ($line -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.*)$') { $map[$Matches[1]] = $Matches[2].Trim() }
    }
    if ($map['tool'] -ne $ToolVersion) { return $map }   # 旧形式でも読む（検証で弾く）
    return $map
}

function Write-Manifest([string]$file, [hashtable]$map) {
    $order = @('tool','target','target_size','original_sha256','original_characteristics',
               'patched_sha256','patched_characteristics','backup','backup_sha256','applied_at')
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($key in $order) { if ($map.ContainsKey($key)) { $lines.Add("$key=$($map[$key])") } }
    $temp = "$file.tmp"
    Set-Content -LiteralPath $temp -Value $lines -Encoding UTF8
    # 失敗時に古い内容が残らないよう、置き換え前に消しておく。
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    Move-Item -LiteralPath $temp -Destination $file -Force
}

# LAA ビットの2バイト以外が同一かを確認する（別バージョンの取り違え防止）。
function Test-SameExceptLaa([byte[]]$a, [byte[]]$b, [int]$charsOffset) {
    if ($a.Length -ne $b.Length) { return $false }
    for ($i = 0; $i -lt $a.Length; $i++) {
        if ($i -eq $charsOffset -or $i -eq ($charsOffset + 1)) { continue }
        if ($a[$i] -ne $b[$i]) { return $false }
    }
    return $true
}

function Compare-Bytes([byte[]]$a, [byte[]]$b, [int]$ignoreOffset) {
    if ($a.Length -ne $b.Length) { return -1 }
    for ($i = 0; $i -lt $a.Length; $i++) {
        if ($i -eq $ignoreOffset -or $i -eq ($ignoreOffset + 1)) { continue }
        if ($a[$i] -ne $b[$i]) { return $i }
    }
    return 0
}

if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "対象が見つかりません: $Path" }
$target = (Resolve-Path -LiteralPath $Path).Path
$dir    = Split-Path -Parent $target
$backup = "$target.laa-backup"
$manifestPath = Join-Path $dir 'leeyes_laa_patch.txt'
$tempNew = "$target.laa-new"

# ---------------------------------------------------------------- revert
if ($Revert) {
    if (-not (Test-Path -LiteralPath $backup -PathType Leaf)) { throw "バックアップがありません: $backup" }

    $currentBytes = [System.IO.File]::ReadAllBytes($target)
    $currentInfo  = Read-PeInfo $currentBytes
    $currentHash  = Get-FileSha256 $target
    $backupHash   = Get-FileSha256 $backup

    # すでに元に戻っている場合は成功扱い（二重 revert を失敗にしない）
    if (-not $currentInfo.IsLaa) {
        if ($backupHash -eq $currentHash) {
            "ALREADY REVERTED  path=$target"
            "  sha256=$currentHash"
            "  characteristics=0x$($currentInfo.Characteristics.ToString('X4')) LAA=false"
            exit 0
        }
        throw "対象は LAA ではありません（復元の必要がありません）。sha256=$currentHash"
    }

    $manifest = Read-Manifest $manifestPath
    if (-not $manifest) {
        # 回復経路: マニフェストが無い/壊れていても、バックアップが「現在のファイルから
        # LAA ビットだけを変えたもの」であることをバイト単位で確認してから復元する。
        Write-Warning "マニフェストがありません（$manifestPath）。バックアップと照合して復元します。"
        $backupInfo = Read-PeInfo ([System.IO.File]::ReadAllBytes($backup))
        if (-not (Test-SameExceptLaa $currentBytes ([System.IO.File]::ReadAllBytes($backup)) $backupInfo.CharsOffset)) {
            throw "バックアップが現在のファイルと一致しません（別のバージョンの可能性）。中止しました。"
        }
        $manifest = @{
            original_sha256 = $backupHash
            patched_sha256  = $currentHash
            backup_sha256   = $backupHash
        }
    } else {
        $required = @('original_sha256','patched_sha256','backup_sha256')
        $missing = @($required | Where-Object { -not $manifest[$_] })
        if ($missing.Count -gt 0) {
            if (-not $Force) { throw "マニフェストが必要な項目を欠いています: $($missing -join ', ') （-Force で続行可）" }
            Write-Warning "マニフェストの項目不足: $($missing -join ', ')"
        }
        if ($manifest['backup_sha256'] -and $backupHash -ne $manifest['backup_sha256']) {
            throw "バックアップの SHA-256 が記録と一致しません: backup=$backupHash expected=$($manifest['backup_sha256'])"
        }
        if ($manifest['original_sha256'] -and $backupHash -ne $manifest['original_sha256']) {
            throw "バックアップが元ファイルと一致しません: backup=$backupHash expected=$($manifest['original_sha256'])"
        }
        if ($manifest['patched_sha256'] -and $currentHash -ne $manifest['patched_sha256']) {
            if (-not $Force) {
                throw "現在の対象はこのツールでパッチしたファイルではありません（変更されています）。中止しました。current=$currentHash expected=$($manifest['patched_sha256'])"
            }
            Write-Warning '現在の対象がパッチ時のハッシュと一致しません（-Force で続行）'
        }
    }

    $backupBytes = [System.IO.File]::ReadAllBytes($backup)
    $backupInfo  = Read-PeInfo $backupBytes
    if ($backupInfo.IsLaa) { throw 'バックアップ側に LAA ビットが立っています（整合性が取れません）' }

    "REVERT TARGET path=$target"
    "  sha256(current) = $currentHash"
    "  sha256(backup)  = $backupHash"
    "  characteristics = 0x$($currentInfo.Characteristics.ToString('X4')) -> 0x$($backupInfo.Characteristics.ToString('X4'))"
    if ($WhatIf) { 'WhatIf: 復元しません'; exit 0 }

    try {
        [System.IO.File]::WriteAllBytes($tempNew, $backupBytes)
        if ((Get-FileSha256 $tempNew) -ne $backupHash) { throw '一時ファイルの検証に失敗しました' }
        # 3番目の引数に $null を渡すと空文字に変換されて失敗するため NullString を使う
        [System.IO.File]::Replace($tempNew, $target, [NullString]::Value)
    } catch {
        Remove-Item -Force $tempNew -ErrorAction SilentlyContinue
        throw "復元の置換に失敗しました（Leeyes が起動中の可能性があります）: $($_.Exception.Message)"
    }

    $restoredHash = Get-FileSha256 $target
    $restoredInfo = Read-PeInfo ([System.IO.File]::ReadAllBytes($target))
    if ($restoredHash -ne $backupHash -or $restoredInfo.IsLaa) {
        throw "復元後の検証に失敗しました: sha256=$restoredHash LAA=$($restoredInfo.IsLaa)"
    }
    'REVERT OK'
    "  sha256(after)   = $restoredHash"
    "  characteristics = 0x$($restoredInfo.Characteristics.ToString('X4')) (LAA off)"
    '  backup/manifest は残しています（再適用できます）'
    exit 0
}

# ---------------------------------------------------------------- patch
$originalBytes = [System.IO.File]::ReadAllBytes($target)
$info = Read-PeInfo $originalBytes
if (-not $info.Is32Bit) { throw "32bit PE ではありません (Machine=0x$($info.Machine.ToString('X4')))" }
if (-not $info.IsPe32)  { throw "PE32 ではありません (Optional Header Magic=0x$($info.Magic.ToString('X4')))" }
if ($info.SectionCount -lt 1) { throw "セクションがありません (NumberOfSections=0)" }

$originalHash = Get-FileSha256 $target
if ($info.IsLaa) {
    "ALREADY PATCHED  path=$target"
    "  sha256=$originalHash"
    "  characteristics=0x$($info.Characteristics.ToString('X4')) LAA=true"
    if ((Test-Path -LiteralPath $backup) -and -not (Test-Path -LiteralPath $manifestPath)) {
        $backupHash = Get-FileSha256 $backup
        $backupBytes = [System.IO.File]::ReadAllBytes($backup)
        $backupInfo = Read-PeInfo $backupBytes
        if (-not $backupInfo.IsLaa -and
            (Test-SameExceptLaa $originalBytes $backupBytes $backupInfo.CharsOffset)) {
            if ($WhatIf) { 'WhatIf: 記録を作り直しません'; exit 0 }
            Write-Manifest $manifestPath @{
                tool = $ToolVersion
                target = $target
                target_size = $originalBytes.Length
                original_sha256 = $backupHash
                original_characteristics = ('0x' + $backupInfo.Characteristics.ToString('X4'))
                patched_sha256 = $originalHash
                patched_characteristics = ('0x' + $info.Characteristics.ToString('X4'))
                backup = $backup
                backup_sha256 = $backupHash
                applied_at = (Get-Date).ToString('o')
            }
            "  記録ファイルを作り直しました: $manifestPath"
        } else {
            Write-Warning '記録ファイルを作り直せませんでした（バックアップが現在のファイルと一致しません）。'
        }
    }
    exit 0
}

# 既存バックアップ/マニフェストとの整合性（別バージョンの取り違えを防ぐ）
if (Test-Path -LiteralPath $backup -PathType Leaf) {
    $existingHash = Get-FileSha256 $backup
    if ($existingHash -ne $originalHash) {
        if (-not $Force) {
            throw "既存バックアップが別のファイルです: backup=$existingHash target=$originalHash （退避するか -Force を指定してください）"
        }
        Write-Warning '既存バックアップを上書きします（-Force）'
    }
}
$existingManifest = Read-Manifest $manifestPath
if ($existingManifest -and $existingManifest['original_sha256'] -and
    $existingManifest['original_sha256'] -ne $originalHash -and -not $Force) {
    throw "既存マニフェストが別のファイルを記録しています: manifest=$($existingManifest['original_sha256']) target=$originalHash （-Force で上書き可）"
}

$patchedBytes = [byte[]]$originalBytes.Clone()
$newChars     = [uint16]($info.Characteristics -bor $LaaBit)
$charsBytes   = [BitConverter]::GetBytes($newChars)
$patchedBytes[$info.CharsOffset]     = $charsBytes[0]
$patchedBytes[$info.CharsOffset + 1] = $charsBytes[1]

$diff = Compare-Bytes $originalBytes $patchedBytes $info.CharsOffset
if ($diff -ne 0) { throw "フラグ以外に差分があります (offset=$diff)。中止しました。" }

$expectedHash = [System.BitConverter]::ToString(
    [System.Security.Cryptography.SHA256]::Create().ComputeHash($patchedBytes)).Replace('-','')

"PATCH TARGET  path=$target"
"  size                 = $($originalBytes.Length)"
"  sha256(before)       = $originalHash"
"  characteristics      = 0x$($info.Characteristics.ToString('X4')) -> 0x$($newChars.ToString('X4'))"
"  sha256(expected)     = $expectedHash"
if ($WhatIf) { 'WhatIf: 書き込みません'; exit 0 }

# 一時ファイルへ書いて読み直し検証 -> アトミック置換（旧ファイルはバックアップへ）
[System.IO.File]::WriteAllBytes($tempNew, $patchedBytes)
try {
    $tempBytes = [System.IO.File]::ReadAllBytes($tempNew)
    if (Compare-Bytes $patchedBytes $tempBytes $info.CharsOffset) { throw '一時ファイルの内容が一致しません' }
    if ((Get-FileSha256 $tempNew) -ne $expectedHash) { throw '一時ファイルの SHA-256 が一致しません' }
    $tempInfo = Read-PeInfo $tempBytes
    if (-not $tempInfo.IsLaa) { throw '一時ファイルに LAA ビットが立っていません' }
} catch {
    Remove-Item -Force $tempNew -ErrorAction SilentlyContinue
    throw
}

try {
    [System.IO.File]::Replace($tempNew, $target, $backup)
} catch {
    Remove-Item -Force $tempNew -ErrorAction SilentlyContinue
    throw "置換に失敗しました（Leeyes が起動中の可能性があります）: $($_.Exception.Message)"
}

# 置換後の再検証（失敗したらバックアップから戻す）
try {
    $afterBytes = [System.IO.File]::ReadAllBytes($target)
    $afterInfo  = Read-PeInfo $afterBytes
    $afterHash  = Get-FileSha256 $target
    if (-not $afterInfo.IsLaa) { throw 'LAA ビットが立っていません' }
    if ($afterHash -ne $expectedHash) { throw "SHA-256 が想定と違います: $afterHash" }
    if (Compare-Bytes $originalBytes $afterBytes $info.CharsOffset) { throw 'フラグ以外のバイトが変化しています' }
} catch {
    [System.IO.File]::Replace($backup, $target, [NullString]::Value)
    throw "適用後の検証に失敗したため元に戻しました: $($_.Exception.Message)"
}

$backupHash = Get-FileSha256 $backup
if ($backupHash -ne $originalHash) { Write-Warning "バックアップの SHA-256 が元ファイルと一致しません: $backupHash" }

$manifest = @{
    tool                    = $ToolVersion
    target                  = $target
    target_size             = $originalBytes.Length
    original_sha256         = $originalHash
    original_characteristics= ('0x' + $info.Characteristics.ToString('X4'))
    patched_sha256          = $afterHash
    patched_characteristics = ('0x' + $newChars.ToString('X4'))
    backup                  = $backup
    backup_sha256           = $backupHash
    applied_at              = (Get-Date).ToString('o')
}
try {
    Write-Manifest $manifestPath $manifest
} catch {
    # パッチ自体は完了しており、バックアップからは戻せる。記録だけが残らない。
    Write-Warning "パッチは完了しましたが、記録ファイルを書けませんでした: $manifestPath"
    Write-Warning "-Revert はバックアップから実行できます。"
}

"PATCH OK"
"  sha256(after)   = $afterHash"
"  backup          = $backup"
"  manifest        = $manifestPath"
"  revert          = powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Path `"$target`" -Revert"
exit 0
