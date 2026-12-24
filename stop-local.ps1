$ErrorActionPreference = 'Stop'
$statePath = Join-Path $env:LOCALAPPDATA 'CsuDkLocal\data\server.json'
$pythonPath = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $statePath)) {
    Write-Output 'No local server receipt found.'
    exit 0
}
$saved = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
$running = Get-Process -Id $saved.pid -ErrorAction SilentlyContinue
if (-not $running) {
    Remove-Item -LiteralPath $statePath
    Write-Output 'The local server is already stopped.'
    exit 0
}
if ($saved.projectDir -ne $PSScriptRoot -or $running.Path -ne $saved.executable -or
    $running.StartTime.ToUniversalTime().Ticks.ToString() -ne $saved.startedUtcTicks) {
    throw 'Process identity does not match the receipt. No process has been stopped.'
}
Stop-Process -Id $running.Id
$launcher = Get-Process -Id $saved.launcherPid -ErrorAction SilentlyContinue
if ($launcher -and $launcher.Path -eq $pythonPath -and
    $launcher.StartTime.ToUniversalTime().Ticks.ToString() -eq $saved.launcherStartedUtcTicks) {
    Stop-Process -Id $launcher.Id -ErrorAction SilentlyContinue
}
Remove-Item -LiteralPath $statePath
Write-Output 'Local server stopped. Account data has been preserved.'
