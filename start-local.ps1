param([switch]$OpenBrowser)
$ErrorActionPreference = 'Stop'
$projectDir = $PSScriptRoot
$dataDir = Join-Path $env:LOCALAPPDATA 'CsuDkLocal\data'
$statePath = Join-Path $dataDir 'server.json'
$pythonPath = Join-Path $projectDir '.venv\Scripts\python.exe'
$configPath = Join-Path $projectDir '.env.local'
$localUrl = 'http://127.0.0.1:8443'

# Apply a Windows DACL before the application creates any credentials.
[void][System.IO.Directory]::CreateDirectory($dataDir)
$ownerSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$systemSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$acl = [System.IO.Directory]::GetAccessControl(
    $dataDir, [System.Security.AccessControl.AccessControlSections]::Access)
$acl.SetAccessRuleProtection($true, $false)
foreach ($existingRule in @($acl.Access)) {
    [void]$acl.RemoveAccessRuleSpecific($existingRule)
}
foreach ($sid in @($ownerSid, $systemSid)) {
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
    [void]$acl.AddAccessRule($rule)
}
# Update the DACL alone; do not request owner/audit privileges on repeat starts.
[System.IO.Directory]::SetAccessControl($dataDir, $acl)

if (Test-Path -LiteralPath $statePath) {
    $saved = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
    $running = Get-Process -Id $saved.pid -ErrorAction SilentlyContinue
    if ($running -and $saved.projectDir -eq $projectDir -and $running.Path -eq $saved.executable -and
        $running.StartTime.ToUniversalTime().Ticks.ToString() -eq $saved.startedUtcTicks) {
        Write-Output "Already running: $localUrl"
        if ($OpenBrowser) { Start-Process $localUrl }
        exit 0
    }
}

if (-not (Test-Path -LiteralPath $configPath)) {
    Copy-Item -LiteralPath (Join-Path $projectDir '.env.local.example') -Destination $configPath
}

# Restrict this launcher to a local, single-user service regardless of inherited settings.
$env:CSU_DK_ENV_FILE = $configPath
$env:CSU_DK_DATA_DIR = $dataDir
$env:CSU_DK_HOST = '127.0.0.1'
$env:CSU_DK_PORT = '8443'
$env:CSU_DK_COOKIE_SECURE = 'false'
$env:CSU_DK_TRUST_PROXY = 'false'
$env:CSU_DK_TRUSTED_PROXIES = ''
$env:CSU_DK_ALLOWED_EMAILS = 'local@example.com'
$env:CSU_DK_MAX_ACCOUNTS = '1'
$env:CSU_DK_NETWORK_MODE = 'direct'
$env:CSU_DK_PROXIES = ' '
# Windows PowerShell removes environment variables assigned ''. A space survives
# inheritance and the application's validators normalize it to an empty value.
$env:PLUNK_SECRET_KEY = ' '
$env:MAIL_FROM = ' '
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'

Push-Location $projectDir
$server = $null
$service = $null
try {
    & uv sync --locked
    if ($LASTEXITCODE -ne 0) { throw 'Dependency setup failed.' }
    if (Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue) {
        throw 'Port 8443 is already in use. No existing process has been stopped.'
    }
    $server = Start-Process -FilePath $pythonPath -ArgumentList '-m', 'app' `
        -WorkingDirectory $projectDir -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $dataDir 'server.out.log') `
        -RedirectStandardError (Join-Path $dataDir 'server.err.log')
    $ready = $false
    for ($attempt = 0; $attempt -lt 25; $attempt++) {
        Start-Sleep -Milliseconds 400
        $server.Refresh()
        if ($server.HasExited) { throw "Server exited. See $dataDir\server.err.log" }
        try {
            $health = Invoke-RestMethod -Uri "$localUrl/api/health" -TimeoutSec 2
            if ($health.ok) { $ready = $true; break }
        } catch { }
    }
    if (-not $ready) {
        throw "Startup timed out. See $dataDir\server.err.log"
    }
    # Windows venv python.exe can be a launcher; record the actual listener.
    $listener = Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort 8443 -State Listen
    $serviceInfo = Get-CimInstance Win32_Process -Filter "ProcessId=$($listener.OwningProcess)"
    if ($serviceInfo.ProcessId -ne $server.Id -and $serviceInfo.ParentProcessId -ne $server.Id) {
        throw 'The listening process does not belong to this launch.'
    }
    $service = Get-Process -Id $serviceInfo.ProcessId
    [pscustomobject]@{
        pid = $service.Id
        startedUtcTicks = $service.StartTime.ToUniversalTime().Ticks.ToString()
        executable = $service.Path
        projectDir = $projectDir
        launcherPid = $server.Id
        launcherStartedUtcTicks = $server.StartTime.ToUniversalTime().Ticks.ToString()
        launcherExecutable = $pythonPath
    } | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding UTF8
    Write-Output "Started: $localUrl"
    Write-Output "Local management account: local@example.com (no email delivery)."
    Write-Output "Private data: $dataDir"
    Write-Output 'School access uses this PC''s current network. Use campus VPN only if needed. Keep the PC awake.'
    if ($OpenBrowser) { Start-Process $localUrl }
} catch {
    # Only terminate processes created by this invocation, never an arbitrary port owner.
    if ($server) {
        $launchProcess = Get-Process -Id $server.Id -ErrorAction SilentlyContinue
        if ($launchProcess -and $launchProcess.Path -eq $pythonPath -and
            $launchProcess.StartTime.ToUniversalTime().Ticks -eq $server.StartTime.ToUniversalTime().Ticks) {
            $children = Get-CimInstance Win32_Process -Filter "ParentProcessId=$($server.Id)"
            foreach ($child in $children) {
                if ($child.Name -eq 'python.exe' -and $child.CommandLine -match '\s-m\s+app(?:\s|$)') {
                    Stop-Process -Id $child.ProcessId -ErrorAction SilentlyContinue
                }
            }
            Stop-Process -Id $server.Id -ErrorAction SilentlyContinue
        }
    }
    throw
} finally {
    Pop-Location
}
