param(
    [string]$Date = (Get-Date -Format 'yyMMdd')
)

$ErrorActionPreference = 'Stop'

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$archive = Join-Path $projectRoot ("Release\LeeyesStartupDiag-$Date.zip")
$stage = Join-Path ([System.IO.Path]::GetTempPath()) ('LeeyesStartupDiag-' + [guid]::NewGuid().ToString('N'))

$files = @(
    @{ Source = 'Debug\LeeyesW.exe'; Name = 'LeeyesW.exe' },
    @{ Source = 'Debug\inject_dll.dll'; Name = 'inject_dll.dll' },
    @{ Source = 'Release\WIC_Loader.spi'; Name = 'WIC_Loader.spi' },
    @{ Source = 'diagnostic\startup\inject_dll.ini'; Name = 'inject_dll.ini' },
    @{ Source = 'diagnostic\startup\START_HERE.txt'; Name = 'START_HERE.txt' },
    @{ Source = 'diagnostic\startup\redact_log.ps1'; Name = 'redact_log.ps1' },
    @{ Source = 'diagnostic\startup\redact_log.bat'; Name = 'redact_log.bat' }
)

New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
try {
    foreach ($item in $files) {
        $source = Join-Path $projectRoot $item.Source
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "Missing package input: $source"
        }
        Copy-Item -LiteralPath $source -Destination (Join-Path $stage $item.Name)
    }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $archive -CompressionLevel Optimal -Force
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $entries = [System.IO.Compression.ZipFile]::OpenRead($archive)
    try {
        $expected = @($files | ForEach-Object { $_.Name } | Sort-Object)
        $actual = @($entries.Entries | ForEach-Object { $_.FullName } | Sort-Object)
        if (($expected -join '|') -ne ($actual -join '|')) {
            throw "Unexpected ZIP entries: $($actual -join ', ')"
        }
    }
    finally {
        $entries.Dispose()
    }
    Get-FileHash -Algorithm SHA256 -LiteralPath $archive | Format-List Path,Hash

    # ビルドごとにシンボルを退避する（後続ビルドで Debug が上書きされても、
    # このZIPのログを正しいシンボルで解析できるようにする）。
    $symbols = Join-Path $projectRoot ("Release\LeeyesStartupDiag-$Date.symbols")
    New-Item -ItemType Directory -Path $symbols -Force | Out-Null
    foreach ($name in @('inject_dll.dll', 'inject_dll.pdb', 'inject_dll.map', 'LeeyesW.exe', 'LeeyesW.pdb')) {
        $source = Join-Path $projectRoot (Join-Path 'Debug' $name)
        if (Test-Path -LiteralPath $source -PathType Leaf) {
            Copy-Item -LiteralPath $source -Destination (Join-Path $symbols $name) -Force
        }
    }

    # ログの dll_binary sha256= と突き合わせるための記録。
    # ZIP に入れたのと同じバイト列（ステージ上のコピー）をハッシュする。
    $stagedDll = Join-Path $stage 'inject_dll.dll'
    $stagedExe = Join-Path $stage 'LeeyesW.exe'
    $dllHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $stagedDll).Hash
    $buildInfo = Join-Path $projectRoot ("Release\LeeyesStartupDiag-$Date.buildinfo.txt")
    $lines = @(
        "zip_sha256=$((Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash)",
        "inject_dll_sha256=$dllHash",
        "inject_dll_sha256_prefix=$($dllHash.Substring(0, 16))",
        "leeyesw_sha256=$((Get-FileHash -Algorithm SHA256 -LiteralPath $stagedExe).Hash)",
        "symbols_dir=$symbols",
        "inject_dll_pdb=$(Join-Path $symbols 'inject_dll.pdb')",
        "inject_dll_map=$(Join-Path $symbols 'inject_dll.map')"
    )
    Set-Content -LiteralPath $buildInfo -Value $lines -Encoding UTF8
    Write-Host "buildinfo: $buildInfo"
    Write-Host "symbols: $symbols"
}
finally {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
