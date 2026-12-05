param(
    [string]$Path = '',
    [switch]$Preview
)

# 共有しても差し支えないように、既に出力済みの診断ログからパスとファイル名を伏せる。
# 例外コード・EIP・モジュール名・終了コード・件数など、切り分けに要る値は残す。
#
# 使い方:
#   powershell -ExecutionPolicy Bypass -File redact_log.ps1 -Path "C:\...\Leeyes"
#   powershell -ExecutionPolicy Bypass -File redact_log.ps1 -Path "C:\...\Leeyes" -Preview
#
# 出力: 同じフォルダに *_redacted.txt を作る。元のファイルは変更しない。

$ErrorActionPreference = 'Stop'

if (-not $Path) {
    # Leeyes.exe と同じフォルダに置いて実行する使い方と、リポジトリから実行する使い方の両方に対応する。
    if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'Leeyes_startup_diagnostic.txt')) {
        $Path = $PSScriptRoot
    } else {
        $Path = (Resolve-Path (Join-Path $PSScriptRoot '..\..\Leeyes')).Path
    }
}
if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
    throw "Folder not found: $Path"
}

$targets = Get-ChildItem -LiteralPath $Path -File |
    Where-Object { $_.Name -in @(
        'Leeyes_startup_diagnostic.txt',
        'inject_dll_failure_debug.txt',
        'inject_dll_image_plugin_debug.txt',
        'inject_dll_file_move_batch.txt',
        'inject_dll_tree_batch_log.txt',
        # 以前のビルドが使っていた名前
        '_image_plugin_debug.txt',
        '_file_move_batch.txt',
        '_tree_batch_log.txt') }
if (-not $targets) {
    throw "No diagnostic logs found in $Path"
}

# 伏せるのは利用者フォルダ名だけ。実パスを見ないと切り分けられない不具合
# （全角のユーザー名・長いパス）があるため、フォルダ構成とファイル名は残す。
# ASCII は X、全角は同じ幅の「あ」に置き換え、長さを保つ。
function Mask-Segment([string]$segment) {
    # CP932 のバイト長を保つ: 1バイト文字は X、2バイト文字は「あ」
    $encoding = [System.Text.Encoding]::GetEncoding(932)
    $masked = ''
    foreach ($ch in $segment.ToCharArray()) {
        if ($encoding.GetByteCount([string]$ch) -ge 2) { $masked += [char]0x3042 } else { $masked += 'X' }
    }
    return $masked
}

function Get-MaskNames {
    $names = @()
    foreach ($variable in @('USERNAME', 'COMPUTERNAME')) {
        $value = [Environment]::GetEnvironmentVariable($variable)
        if ($value) { $names += $value }
    }
    $profile = [Environment]::GetEnvironmentVariable('USERPROFILE')
    if ($profile) {
        $leaf = ($profile -split '[\\/]')[-1]
        if ($leaf) { $names += $leaf }
    }
    return $names
}

function Redact-Value([string]$text) {
    if ([string]::IsNullOrEmpty($text)) { return $text }
    $names = Get-MaskNames
    $parts = $text -split '([\\/])'
    $result = ''
    $previous = ''
    foreach ($part in $parts) {
        if ($part -eq '\' -or $part -eq '/') { $result += $part; continue }
        $mask = $false
        if ($part -ne '') {
            $usersChild = ($previous -ieq 'Users') -or ($previous -ieq 'Documents and Settings')
            if ($usersChild -and $part -ine 'Public' -and $part -ine 'Default') { $mask = $true }
            foreach ($name in $names) {
                if ($part -ieq $name) { $mask = $true }
            }
        }
        if ($mask) { $result += (Mask-Segment $part) } else { $result += $part }
        $previous = $part
    }
    return $result
}

$keyedPattern = '(?<k>\b(?:exe|dll|module|cwd|temp|tmp_env|input|alias|query|resolved|before|after|original|returned|title|text|path|path_utf8|path0|path1|path2))=\[(?<v>[^\]]*)\]'
$drivePattern = '[A-Za-z]:\\[^\]\r\n"]*'
$keyed = [System.Text.RegularExpressions.Regex]::new($keyedPattern)
$drivePath = [System.Text.RegularExpressions.Regex]::new($drivePattern)

$keyedEvaluator = [System.Text.RegularExpressions.MatchEvaluator]{
    param($match)
    $value = $match.Groups['v'].Value
    if ($value -eq '' -or $value.StartsWith('<redacted')) { return $match.Value }
    $script:replaced++
    return "$($match.Groups['k'].Value)=[$(Redact-Value $value)]"
}
$drivePathEvaluator = [System.Text.RegularExpressions.MatchEvaluator]{
    param($match)
    if ($match.Value.Length -eq 0 -or $match.Value.StartsWith('<path#') -or $match.Value.StartsWith('<redacted')) { return $match.Value }
    $script:replaced++
    return (Redact-Value $match.Value)
}

$maskNames = (Get-MaskNames | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_) }) -join '|'
$usersChild = [System.Text.RegularExpressions.Regex]::new('(?i)(?:Users|Documents and Settings)[\\/](?<s>[^\\/\]\r\n]+)')
$usersChildEvaluator = [System.Text.RegularExpressions.MatchEvaluator]{
    param($match)
    $value = $match.Groups['s'].Value
    if ($value -ieq 'Public' -or $value -ieq 'Default' -or $value.StartsWith('<') -or $value -match '^X+$' -or $value -match '^あ+$') { return $match.Value }
    $script:replaced++
    return $match.Value.Replace($value, (Mask-Segment $value))
}
if ($maskNames) {
    $nameSegment = [System.Text.RegularExpressions.Regex]::new("(?i)(?<=[\\/])(?:$maskNames)(?=[\\/\]\s]|$)")
    $nameSegmentEvaluator = [System.Text.RegularExpressions.MatchEvaluator]{
        param($match)
        $script:replaced++
        return (Mask-Segment $match.Value)
    }
} else {
    $nameSegment = [System.Text.RegularExpressions.Regex]::new('(?!)')
    $nameSegmentEvaluator = [System.Text.RegularExpressions.MatchEvaluator]{ param($match) return $match.Value }
}

$total = 0
foreach ($file in $targets) {
    $text = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::Default)
    $replaced = 0
    $text = $keyed.Replace($text, $keyedEvaluator)
    $text = $drivePath.Replace($text, $drivePathEvaluator)
    # キー外の値、UNC、/ 区切り、値の中の ] で抽出が途切れた場合を拾う。
    $text = $usersChild.Replace($text, $usersChildEvaluator)
    $text = $nameSegment.Replace($text, $nameSegmentEvaluator)
    $userProfile = [Environment]::GetEnvironmentVariable('USERPROFILE')
    if ($userProfile) {
        $text = $text.Replace($userProfile, '<user>')
    }
    $total += $replaced

    if ($Preview) {
        Write-Host "=== $($file.Name) ($replaced replacements) ==="
        $text -split "`r?`n" | Select-Object -First 40
        continue
    }
    $out = Join-Path $file.DirectoryName ($file.BaseName + '_redacted.txt')
    [System.IO.File]::WriteAllText($out, $text, [System.Text.Encoding]::Default)
    Write-Host ("{0}: {1} replacements -> {2}" -f $file.Name, $replaced, (Split-Path $out -Leaf))
}
Write-Host "TOTAL_REPLACEMENTS=$total"
