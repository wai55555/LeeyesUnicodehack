param(
    [string]$Date = (Get-Date -Format 'yyMMdd')
)

$ErrorActionPreference = 'Stop'

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$archive = Join-Path $projectRoot ("Release\LeeyesStartupDiag-$Date.zip")
$sourceExe = Join-Path $projectRoot 'Leeyes\Leeyes.exe'
$stage = Join-Path ([System.IO.Path]::GetTempPath()) ('LeeyesStartupDiagTest-' + [guid]::NewGuid().ToString('N'))
$originalBackground = [Environment]::GetEnvironmentVariable('LEYEESW_BACKGROUND', 'Process')
$launcher = $null
$childId = 0

New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
try {
    Expand-Archive -LiteralPath $archive -DestinationPath $stage
    Copy-Item -LiteralPath $sourceExe -Destination (Join-Path $stage 'Leeyes.exe')
    [Environment]::SetEnvironmentVariable('LEYEESW_BACKGROUND', '1', 'Process')
    $launcher = Start-Process -FilePath (Join-Path $stage 'LeeyesW.exe') `
        -WorkingDirectory $stage -PassThru
    $logPath = Join-Path $stage 'Leeyes_startup_diagnostic.txt'
    # StartupWatch=1 keeps the launcher alive while Leeyes runs, so wait for the
    # log stages instead of waiting for the launcher to exit.
    $deadline = (Get-Date).AddSeconds(40)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $logPath -PathType Leaf) {
            $text = Get-Content -LiteralPath $logPath -Raw
            if ($text -match 'stage=startup_observation' -and $text -match 'stage=child_watch_begin') {
                break
            }
        }
        if ($launcher.HasExited) {
            throw 'Diagnostic launcher exited before the startup stages were logged'
        }
        Start-Sleep -Milliseconds 250
    }
    $events = Get-Content -LiteralPath $logPath
    $childEntry = $events | Where-Object { $_ -match 'stage=child_created_suspended child_pid=(\d+)' } | Select-Object -Last 1
    if ($childEntry -match 'child_pid=(\d+)') { $childId = [int]$Matches[1] }
    foreach ($required in @('stage=child_resumed', 'stage=dll_attach_complete',
            'stage=internal_init_complete', 'stage=startup_observation',
            'stage=leeyes_binary', 'stage=spi_inventory', 'stage=child_watch_begin')) {
        if (-not ($events | Where-Object { $_.Contains($required) })) {
            throw "Startup log missing $required"
        }
    }
    $observation = $events | Where-Object { $_ -match 'stage=startup_observation' } | Select-Object -Last 1
    if ($observation -notmatch 'main_form=1 child_exited=0') {
        throw "Leeyes did not reach a live main window: $observation"
    }
    if ($events | Where-Object { $_ -match 'stage=exception' }) {
        throw 'An exception was recorded during the normal-startup validation'
    }

    # The child is terminated from outside. This is the case no in-process log can
    # see, so the launcher must still record the exit code.
    $child = Get-Process -Id $childId -ErrorAction SilentlyContinue
    if (-not $child) { throw 'Leeyes child process was not found' }
    Stop-Process -Id $childId -Force
    $exitDeadline = (Get-Date).AddSeconds(15)
    $childExit = $null
    while ((Get-Date) -lt $exitDeadline) {
        $childExit = Get-Content -LiteralPath $logPath |
            Where-Object { $_ -match 'stage=child_exit ' } | Select-Object -Last 1
        if ($childExit) { break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $childExit) {
        throw 'Launcher did not record the child exit code after an external termination'
    }
    Write-Host "PASS: startup log, live main window and child exit code; child PID $childId"
    $events | Select-Object -Last 6
    Write-Host $childExit
}
finally {
    [Environment]::SetEnvironmentVariable('LEYEESW_BACKGROUND', $originalBackground, 'Process')
    if ($childId -gt 0) {
        $child = Get-Process -Id $childId -ErrorAction SilentlyContinue
        if ($child -and $child.Path -eq (Join-Path $stage 'Leeyes.exe')) {
            Stop-Process -Id $childId -Force
            $child.WaitForExit(5000) | Out-Null
        }
    }
    if ($launcher -and -not $launcher.HasExited) {
        Stop-Process -Id $launcher.Id -Force
    }
    Remove-Item -LiteralPath $stage -Recurse -Force
}
