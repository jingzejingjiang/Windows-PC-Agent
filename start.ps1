# =============================================================================
#  Gemini PC Agent - start / stop / status / doctor
#
#  Usage:
#     powershell -ExecutionPolicy Bypass -File start.ps1
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Stop
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Status
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Doctor [-Json]
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Mode tailscale
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Mode cloudflare
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Port 8790
#
#  Modes:
#     tailscale  (opt in) - permanent URL via Tailscale Funnel
#                          https://<host>.<tailnet>.ts.net  (never changes)
#     cloudflare           - temporary URL via Cloudflare Quick Tunnel
#                          https://<random>.trycloudflare.com  (changes each run)
#
#  A configured public URL is written without credentials to public-url.txt.
# =============================================================================

param(
    [switch]$Stop,
    [switch]$Status,
    [switch]$Doctor,
    [switch]$Json,
    [ValidateSet("tailscale", "cloudflare", "none")]
    [string]$Mode = "none",
    [int]$Port = 8767,
    [int]$HttpsPort = 443
)

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

$PythonExe = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    # Fall back to the system Python when the venv has not been created yet.
    $PythonExe = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $PythonExe) { $PythonExe = Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe" }
}

if ($Doctor) {
    if (-not $PythonExe -or -not (Test-Path $PythonExe)) {
        Write-Error "Python interpreter not found (.venv\Scripts\python.exe or system python)."
        exit 1
    }
    $docArgs = @((Join-Path $Root "doctor.py"), "--base-dir", $Root)
    if ($Json) { $docArgs += "--json" }
    & $PythonExe @docArgs
    exit $LASTEXITCODE
}

$Logs = Join-Path $Root "logs"
New-Item -ItemType Directory -Force -Path $Logs | Out-Null

$StateFile = Join-Path $Logs "state.json"
$Heartbeat = Join-Path $Logs "heartbeat.json"
$UrlFile = Join-Path $Root "public-url.txt"
$TokenFile = Join-Path $Root "secret-token.txt"
$AdminTokenFile = Join-Path $Root "admin-token.txt"
$ConfigFile = Join-Path $Root "config.json"

# Load config.json as single source of truth; explicit CLI params override it.
$AdminEnabled = $true
$AdminPort = 8768
$Expose = "private"
$ForceOverwrite = $false
if (Test-Path $ConfigFile) {
    try {
        $cfgJson = Get-Content $ConfigFile -Raw | ConvertFrom-Json
        if (-not $PSBoundParameters.ContainsKey("Port") -and $cfgJson.server.port) {
            $Port = [int]$cfgJson.server.port
        }
        if (-not $PSBoundParameters.ContainsKey("Mode") -and $cfgJson.tunnel.mode) {
            $Mode = [string]$cfgJson.tunnel.mode
        }
        if ($cfgJson.tunnel.expose -in @("public", "private")) {
            $Expose = [string]$cfgJson.tunnel.expose
        }
        if (-not $PSBoundParameters.ContainsKey("HttpsPort") -and $cfgJson.tunnel.https_port) {
            $HttpsPort = [int]$cfgJson.tunnel.https_port
        }
        if ($null -ne $cfgJson.tunnel.force_overwrite) {
            $ForceOverwrite = [bool]$cfgJson.tunnel.force_overwrite
        }
        if ($null -ne $cfgJson.admin.enabled) {
            $AdminEnabled = [bool]$cfgJson.admin.enabled
        }
        if ($cfgJson.admin.port) {
            $AdminPort = [int]$cfgJson.admin.port
        }
    } catch { }
}

if ($HttpsPort -notin @(443, 8443, 10000)) {
    Write-Error "INVALID CONFIG: tunnel.https_port must be 443, 8443, or 10000 (got $HttpsPort)."
    exit 1
}

if ($AdminEnabled -and ($AdminPort -eq $Port)) {
    Write-Error "SECURITY REFUSAL: admin.port ($AdminPort) must NOT equal MCP/tunnel port ($Port)."
    exit 1
}

# pythonw.exe has NO console attached. The watchdog must not share a console
# with the cmd.exe wrapper, otherwise a console control event (CTRL_C sent
# when the wrapper is torn down) kills the watchdog and leaves the agent
# running unsupervised.
$PythonwExe = Join-Path (Split-Path -Parent $PythonExe) "pythonw.exe"
if (-not (Test-Path $PythonwExe)) { $PythonwExe = $PythonExe }
$TailscaleExe = "C:\Program Files\Tailscale\tailscale.exe"
$CloudflaredExe = (Get-Command cloudflared.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
if (-not $CloudflaredExe) {
    $CloudflaredExe = @("C:\Program Files (x86)\cloudflared\cloudflared.exe", "C:\Program Files\cloudflared\cloudflared.exe") |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
}


function Get-PublicUrl {
    <# Returns the base HTTPS URL (no /mcp suffix) ONLY for verified agent-owned Tailscale mappings. #>
    if ($Mode -eq "tailscale" -and (Test-Path $TailscaleExe) -and $PythonExe) {
        try {
            $resolved = (& $PythonExe (Join-Path $Root "tailscale_manager.py") --public-url --https-port $HttpsPort --target-port $Port --expose $Expose --ts-bin $TailscaleExe 2>$null | Select-Object -First 1)
            if ($LASTEXITCODE -eq 0 -and $resolved) {
                $trimmed = $resolved.Trim()
                if ($trimmed) { return $trimmed }
            }
        } catch { }
    }
    # Only fall back to public-url.txt for the cloudflare mode; in tailscale mode
    # a stale file would point at an old, dead quick-tunnel URL.
    if ($Mode -eq "cloudflare" -and (Test-Path $UrlFile)) {
        $raw = (Get-Content $UrlFile -Raw).Trim()
        if ($raw) { return ($raw -replace '/mcp$', '') }
    }
    return $null
}


function Wait-PidsGone {
    <# Block until every PID in the set is really gone; $true when all cleared.
       Stop-Process returns before the kernel drops the process object, and a frozen
       process can outlive it - spawning a replacement into that window is what made
       the 2026-12-16 restart loop. #>
    param([int[]]$Pids, [int]$TimeoutSec = 15)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $left = @()
    while ((Get-Date) -lt $deadline) {
        $left = @($Pids | Where-Object { $_ -gt 0 -and (Get-Process -Id $_ -ErrorAction SilentlyContinue) })
        if ($left.Count -eq 0) { return $true }
        Start-Sleep -Milliseconds 250
    }
    return ($left.Count -eq 0)
}


function Test-AgentScript([string]$CommandLine, [string]$ScriptName) {
    $escaped = [regex]::Escape((Join-Path $Root $ScriptName))
    return $CommandLine -match ('^(?:"[^"]+"|\S+)\s+"?' + $escaped + '"?(?:\s|$)')
}

function Stop-ProcessesGracefully {
    <# Stop agent processes, giving server.py a brief graceful sentinel drain window before force kill. #>
    param([switch]$IncludeTunnel, [switch]$VerboseOutput)

    $watchdogPids = New-Object 'System.Collections.Generic.HashSet[int]'
    $serverPids = New-Object 'System.Collections.Generic.HashSet[int]'
    $adminPids = New-Object 'System.Collections.Generic.HashSet[int]'
    $tunnelPids = New-Object 'System.Collections.Generic.HashSet[int]'

    $started = @{}
    # Match the absolute script path for this installation only. A listener
    # or a PID from a previous run is never proof of ownership.
    Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" -ErrorAction SilentlyContinue |
        ForEach-Object {
            $started[[int]$_.ProcessId] = $_.CreationDate
            $cl = $_.CommandLine
            if (Test-AgentScript $cl 'watchdog.py') { [void]$watchdogPids.Add([int]$_.ProcessId) }
            elseif (Test-AgentScript $cl 'server.py') { [void]$serverPids.Add([int]$_.ProcessId) }
            elseif (Test-AgentScript $cl 'admin.py') { [void]$adminPids.Add([int]$_.ProcessId) }
        }
    if ($IncludeTunnel) {
        Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $watchdogPids.Contains([int]$_.ParentProcessId) } |
            ForEach-Object { $started[[int]$_.ProcessId] = $_.CreationDate; [void]$tunnelPids.Add([int]$_.ProcessId) }
    }

    # Stop watchdog first so it cannot respawn server.py while it is draining gracefully.
    foreach ($wpid in $watchdogPids) {
        if ($started[$wpid] -and (Get-CimInstance Win32_Process -Filter "ProcessId=$wpid" -ErrorAction SilentlyContinue).CreationDate -eq $started[$wpid]) {
            Stop-Process -Id $wpid -Force -ErrorAction SilentlyContinue
            if ($VerboseOutput) { Write-Output "  stopped watchdog PID $wpid" }
        }
    }
    if ($watchdogPids.Count -gt 0 -and -not (Wait-PidsGone -Pids @($watchdogPids) -TimeoutSec 5)) {
        Write-Warning "watchdog still alive after force kill: $($watchdogPids -join ',')"
    }

    # Trigger PID-scoped graceful drain on server.py so active keep-alive / SSE responses finish cleanly.
    $gracefulWaitPids = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($spid in $serverPids) {
        if ($spid -gt 0 -and (Get-Process -Id $spid -ErrorAction SilentlyContinue)) {
            [void]$gracefulWaitPids.Add($spid)
            $sentinelPath = Join-Path $Logs ".graceful-stop-$spid"
            try {
                [System.IO.File]::WriteAllText($sentinelPath, "", (New-Object System.Text.UTF8Encoding $false))
            } catch { }
        }
    }

    if ($gracefulWaitPids.Count -gt 0) {
        for ($i = 0; $i -lt 25; $i++) {
            $anyAlive = $false
            foreach ($spid in $gracefulWaitPids) {
                if (Get-Process -Id $spid -ErrorAction SilentlyContinue) {
                    $anyAlive = $true
                    break
                }
            }
            if (-not $anyAlive) { break }
            Start-Sleep -Milliseconds 150
        }
    }

    foreach ($pidSet in @($serverPids, $adminPids, $tunnelPids)) {
        foreach ($procId in $pidSet) {
            if ($started[$procId] -and (Get-CimInstance Win32_Process -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue).CreationDate -eq $started[$procId]) {
                Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
                if ($VerboseOutput) { Write-Output "  stopped PID $procId" }
            }
        }
    }

    $killedPids = @($serverPids) + @($adminPids) + @($tunnelPids)
    if (-not (Wait-PidsGone -Pids $killedPids -TimeoutSec 15)) {
        Write-Warning "managed processes still alive after force kill: $($killedPids -join ',')"
    }
    # A replacement may only start once the socket is genuinely free.
    for ($i = 0; $i -lt 60; $i++) {
        if (-not (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 250
    }
    $stillListening = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($stillListening) {
        throw "Port $Port belongs to another process. Choose a free port."
    }

    Get-ChildItem -Path $Logs -Filter ".graceful-stop-*" -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
}


function Enter-StartLock {
    <# Cross-session single-instance gate for mutating runs.
       A Local\ mutex would not stop a SYSTEM run and a user run from colliding,
       but an exclusive file handle does; the OS drops it when this process dies,
       so there is no stale-lock cleanup to get wrong. #>
    if ($script:StartLock) { return $true }
    $lockPath = Join-Path $Logs "start.lock"
    for ($attempt = 0; $attempt -lt 3; $attempt++) {
        try {
            $script:StartLock = [System.IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
            break
        } catch [System.UnauthorizedAccessException] {
            $script:StartLockError = "access denied on logs\start.lock (ACL/ownership)"
            return $false
        } catch [System.IO.IOException] {
            # Sharing violation: either a real holder or a benign reader (backup/AV).
            $script:StartLockError = $_.Exception.Message
            if ($attempt -lt 2) { Start-Sleep -Milliseconds 800 }
        } catch {
            $script:StartLockError = $_.Exception.Message
            return $false
        }
    }
    if (-not $script:StartLock) {
        # The holder cannot be read through the locked handle, so it publishes
        # its identity in a sibling file with normal sharing.
        $script:StartLockHolder = "unknown (no holder file)"
        try {
            $hp = Join-Path $Logs "start-holder.txt"
            if (Test-Path $hp) { $script:StartLockHolder = (Get-Content $hp -Raw).Trim() }
        } catch { }
        return $false
    }
    $script:StartLockError = $null
    try {
        # Record who holds it outside the locked handle: a hung run must be
        # diagnosable from another process.
        $info = "{0} pid={1} port={2} mode={3}" -f (Get-Date).ToString('s'), $PID, $Port, $Mode
        Set-Content -Path (Join-Path $Logs "start-holder.txt") -Value $info -Encoding UTF8
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($info)
        $script:StartLock.SetLength(0)
        $script:StartLock.Position = 0
        $script:StartLock.Write($bytes, 0, $bytes.Length)
        $script:StartLock.Flush()
    } catch { }
    return $true
}


function Exit-StartLock {
    <# Release before any unbounded external call (tailscale up/teardown) so a
       hung login prompt cannot hold the lock and make the agent un-stoppable. #>
    if ($script:StartLock) {
        try { $script:StartLock.Dispose() } catch { }
        $script:StartLock = $null
    }
    Remove-Item (Join-Path $Logs "start-holder.txt") -Force -ErrorAction SilentlyContinue
}


function Stop-Agent {
    Write-Output "Stopping Gemini PC Agent..."
    if (-not (Enter-StartLock)) {
        # NOT a no-op: cmd wrappers print "stopped" unconditionally, so the exit
        # code is the only way a caller can tell that nothing was stopped.
        Write-Error "stop NOT performed: another run holds logs\start.lock ($script:StartLockError)"
        exit 2
    }
    Stop-ProcessesGracefully -IncludeTunnel -VerboseOutput
    Exit-StartLock

    if ($Mode -eq "tailscale" -and (Test-Path $TailscaleExe) -and $PythonExe) {
        $tdOut = & $PythonExe (Join-Path $Root "tailscale_manager.py") --teardown --https-port $HttpsPort --target-port $Port --ts-bin $TailscaleExe 2>&1
        Write-Output "  tailscale safe teardown (--https=$HttpsPort): $tdOut"
    }

    Remove-Item $Heartbeat -Force -ErrorAction SilentlyContinue
    Write-Output "Stopped."
    exit 0
}


if ($Stop) { Stop-Agent }

# -----------------------------------------------------------------------------
#  STATUS mode
# -----------------------------------------------------------------------------
if ($Status) {
    Write-Output "===SUMMARY==="

    $beat = $null
    if (Test-Path $Heartbeat) {
        try { $beat = Get-Content $Heartbeat -Raw | ConvertFrom-Json } catch { }
    }

    # A heartbeat file is NOT proof of life: it survives a crash. Only trust
    # it when it is fresh (the watchdog beats every 30 s).
    $HeartbeatMaxAge = 90
    $watchdogAlive = $false
    if ($beat -and $beat.alive) {
        $age = (Get-Date) - [datetime]$beat.timestamp
        $ageSec = [int]$age.TotalSeconds
        if ($ageSec -le $HeartbeatMaxAge) {
            $watchdogAlive = $true
            Write-Output "Watchdog: ALIVE (last beat $($beat.timestamp), ${ageSec}s ago)"
            Write-Output "Mode: $($beat.mode)  Port: $($beat.port)"
        } else {
            Write-Output "Watchdog: DEAD (heartbeat stale: $($beat.timestamp), ${ageSec}s ago)"
            Write-Output "  -> agent is running unsupervised; run start.ps1 to recover"
        }
    } else {
        Write-Output "Watchdog: STOPPED"
    }

    if (Test-Path $StateFile) {
        $st = Get-Content $StateFile -Raw | ConvertFrom-Json
        $sp = Get-Process -Id $st.watchdog_pid -ErrorAction SilentlyContinue
        if ($sp) { Write-Output "WatchdogPID: $($sp.Id) (running)" }
        else { Write-Output "WatchdogPID: not running" }
    }

    # The server can outlive the watchdog, so report that state explicitly.
    if (-not $watchdogAlive) {
        $srvProc = Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
            Where-Object { Test-AgentScript $_.CommandLine 'server.py' } |
            Select-Object -First 1
        if ($srvProc) {
            Write-Output "MCPServer: running (UNSUPERVISED) PID=$($srvProc.ProcessId)"
        }
    }

    try {
        $local = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 5
        Write-Output "LocalHealth: $($local.status)"
    } catch {
        Write-Output "LocalHealth: FAILED"
    }

    if ($AdminEnabled) {
        try {
            $adm = Invoke-RestMethod -Uri "http://127.0.0.1:$AdminPort/health" -TimeoutSec 5
            Write-Output "AdminHealth: OK (http://127.0.0.1:$AdminPort, auth=$($adm.auth))"
        } catch {
            Write-Output "AdminHealth: FAILED (http://127.0.0.1:$AdminPort)"
        }
    }

    $pub = if ($Mode -eq "tailscale") { Get-PublicUrl } else { $null }
    if ($pub) {
        Write-Output "PublicURL: $pub"
        $pubOk = $false
        for ($i = 0; $i -lt 3; $i++) {
            try {
                $ph = Invoke-RestMethod -Uri "$pub/health" -TimeoutSec 25
                Write-Output "PublicHealth: $($ph.status)"
                $pubOk = $true
                break
            } catch {
                Start-Sleep -Seconds 3
            }
        }
        if (-not $pubOk) { Write-Output "PublicHealth: FAILED" }
    } else {
        Write-Output "PublicURL: (none)"
    }

    if (Test-Path $TokenFile) {
        Write-Output "Auth: token required (secret-token.txt present)"
    } else {
        Write-Output "Auth: token missing (startup blocked)"
    }
    Write-Output "============="
    exit 0
}


# -----------------------------------------------------------------------------
#  START mode
# -----------------------------------------------------------------------------

# The single-instance gate is taken later, right before the destructive phase:
# the tailscale preflight above it makes un-timeboxed external calls, and holding
# the lock across those would make a hung login prompt block every future run.

# Ensure admin-token.txt exists when admin dashboard is enabled
if ($AdminEnabled -and (-not (Test-Path $AdminTokenFile))) {
    & (Join-Path $Root "new-token.ps1") -Admin | Out-Null
}

# --- token -------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $TokenFile -PathType Leaf) -or
    ([string](Get-Content $TokenFile -Raw)).Trim().Length -lt 32) {
    Write-Error "Run setup.ps1 before starting the agent. A valid MCP token is required."
    exit 1
}
# Never expose a port owned by an unrelated process through a new mapping.
foreach ($portToCheck in @($Port, $AdminPort)) {
    if ($portToCheck -eq $AdminPort -and -not $AdminEnabled) { continue }
    $expectedScript = if ($portToCheck -eq $Port) { 'server.py' } else { 'admin.py' }
    foreach ($listener in Get-NetTCPConnection -LocalPort $portToCheck -State Listen -ErrorAction SilentlyContinue) {
        $owner = Get-CimInstance Win32_Process -Filter "ProcessId=$($listener.OwningProcess)"
        if (-not (Test-AgentScript $owner.CommandLine $expectedScript)) {
            Write-Error "Port $portToCheck is in use. No services were stopped."
            exit 1
        }
    }
}

# --- tunnel preflight (BEFORE stopping any running agent) --------------------
$publicUrl = $null

if ($Mode -eq "tailscale") {
    if (-not (Test-Path $TailscaleExe)) {
        Write-Error "Tailscale not found at $TailscaleExe. Install it or use -Mode cloudflare."
        exit 1
    }
    # Tailscale must be logged in
    $tsState = (& $TailscaleExe status --json 2>$null | ConvertFrom-Json).BackendState
    if ($tsState -ne "Running") {
        Write-Output "Tailscale backend is '$tsState' - starting it..."
        & $TailscaleExe up 2>&1 | Out-Null
        Start-Sleep -Seconds 4
    }
    # Ensure port ownership / conflict-free isolation before touching Tailscale Serve/Funnel
    $tsArgs = @(
        (Join-Path $Root "tailscale_manager.py"),
        "--apply",
        "--https-port", "$HttpsPort",
        "--target-port", "$Port",
        "--expose", "$Expose",
        "--ts-bin", "$TailscaleExe"
    )
    if ($ForceOverwrite) { $tsArgs += "--force-overwrite" }
    $tsApplyRaw = & $PythonExe @tsArgs 2>&1
    $tsApplyText = ($tsApplyRaw -join "`n")
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Tailscale pre-flight conflict or apply failure on HTTPS port ${HttpsPort}:"
        Write-Output $tsApplyText
        exit 1
    }
    $alreadyConfigured = $false
    try {
        $tsApplyObj = $tsApplyText | ConvertFrom-Json
        if ($tsApplyObj.action -eq "already_configured") { $alreadyConfigured = $true }
        if ($tsApplyObj.public_url) { $publicUrl = [string]$tsApplyObj.public_url }
    } catch {
        if ($tsApplyText -match '"action"\s*:\s*"already_configured"') { $alreadyConfigured = $true }
    }
    if (-not $alreadyConfigured) {
        Start-Sleep -Seconds 2
    }
    if (-not $publicUrl) {
        $publicUrl = Get-PublicUrl
    }
    if (-not $publicUrl) {
        Write-Error "Could not determine the verified Tailscale ($Expose, --https=$HttpsPort) URL."
        & $TailscaleExe $(if ($Expose -eq "private") { "serve" } else { "funnel" }) status 2>&1 | Write-Output
        exit 1
    }
}
elseif ($Mode -eq "cloudflare") {
    if (-not $CloudflaredExe) {
        Write-Error "cloudflared.exe not found in PATH or Program Files."
        exit 1
    }
    # Quick tunnel: the watchdog keeps it alive; the URL is read from its log.
    $publicUrl = $null
}

# --- preflight: the venv pins a known-good `mcp` version -------------------
# A system-wide pip upgrade once broke this agent (mcp 2.x renamed FastMCP).
# The project venv isolates us from that, but verify it before starting.
$VenvPython = Join-Path $Root ".venv\Scripts\python.exe"
if (Test-Path $VenvPython) {
    try {
        $mcpVer = (& $VenvPython -c "import importlib.metadata as m; print(m.version('mcp'))" 2>$null | Select-Object -Last 1)
        if ($mcpVer) {
            $major = [int]($mcpVer -split '\.')[0]
            if ($major -ge 2) {
                Write-Error "The project venv has mcp $mcpVer, but this server needs mcp 1.x (FastMCP). Fix with:"
                Write-Error "  .\.venv\Scripts\python.exe -m pip install -r requirements.txt --force-reinstall"
                exit 1
            }
        }
    } catch {
        Write-Warning "Could not verify the mcp version in the venv."
    }
} else {
    Write-Warning "No project venv found at .venv - falling back to the system Python."
    Write-Warning "Create it to avoid dependency drift:"
    Write-Warning "  python -m venv .venv"
    Write-Warning "  .\.venv\Scripts\python.exe -m pip install -r requirements.txt"
}

# Stop previous instance ONLY after preflight & Tailscale checks succeed.
# Stop this watchdog's own Quick Tunnel even when switching back to local-only.
# Externally managed named tunnels do not belong to the watchdog.
# --- destructive phase: single-instance gate ---------------------------------
# Two concurrent runs would each stop the other's freshly spawned watchdog and
# leave orphan children holding the port; gate from here through the spawn.
if (-not (Enter-StartLock)) {
    Write-Warning "start NOT performed: logs\start.lock held by $script:StartLockHolder"
    exit 3
}

Stop-ProcessesGracefully -IncludeTunnel
if ($Mode -eq "cloudflare") {
    # Only inspect bytes appended during this launch. Preserve old logs.
    $tunnelOffsets = @{}
    foreach ($logName in @("tunnel.log", "tunnel.err.log")) {
        $logPath = Join-Path $Logs $logName
        $tunnelOffsets[$logPath] = [long](Get-Item -LiteralPath $logPath -ErrorAction SilentlyContinue).Length
    }
}

# --- watchdog ----------------------------------------------------------------
# Spawned via WMI so it is NOT tied to this script's job object and survives
# the shell closing. It keeps the MCP server + tunnel alive and restarts them.
function Start-Detached {
    param([string]$CommandLine, [string]$WorkingDirectory)
    $cmd = "cmd.exe /c `"pushd `"$WorkingDirectory`" && $CommandLine`""
    # WMI Win32_Process.Create gives the cmd wrapper a fresh console, which Windows
    # Terminal shows as a visible tab and keeps open for the watchdog's lifetime.
    # WScript.Shell.Run with window style 0 hides that console (same pattern as
    # companion.vbs / start-tunnel.ps1).
    $shell = New-Object -ComObject WScript.Shell
    $null = $shell.Run($cmd, 0, $false)
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 250
        $real = Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
            Where-Object { Test-AgentScript $_.CommandLine 'watchdog.py' } |
            Sort-Object CreationDate -Descending | Select-Object -First 1
        if ($real) { return [int]$real.ProcessId }
    }
    return 0
}

$watchdogOut = Join-Path $Logs "watchdog.out.log"
$watchdogErr = Join-Path $Logs "watchdog.err.log"

# Write the runtime config BEFORE spawning the watchdog.
# The watchdog reads this file at startup, and WMI-spawned processes do not
# inherit environment variables - so this file is the only way it learns the
# mode and port. The watchdog reads the token from its private file.
# `port` is the local MCP port; `target` is what the tunnel forwards to.
@{
    mode            = $Mode
    expose          = $Expose
    https_port      = $HttpsPort
    force_overwrite = $ForceOverwrite
    target          = $Port
    port            = $Port
    admin_enabled   = $AdminEnabled
    admin_port      = $AdminPort
} | ConvertTo-Json | Set-Content -Path (Join-Path $Logs "runtime.json") -Encoding UTF8

$watchdogCmd = "`"$PythonwExe`" `"$Root\watchdog.py`" >> `"$watchdogOut`" 2>> `"$watchdogErr`""
$watchdogPid = Start-Detached -CommandLine $watchdogCmd -WorkingDirectory $Root
if ($watchdogPid -eq 0) {
    # CommandLine is unreadable for processes in another session/integrity level,
    # so the spawn can succeed while the PID stays unknown. Say so instead of
    # pretending state.json is authoritative.
    Write-Warning "watchdog PID could not be resolved (process may still be running); state.json will carry 0"
}
Exit-StartLock

# --- wait for the server -----------------------------------------------------
# Listening is not readiness: a trampoline or a frozen instance can hold the
# socket while the real server never finishes starting. Require /health to answer.
$ready = $false
$healthUrl = "http://127.0.0.1:$Port/health"
for ($i = 0; $i -lt 400; $i++) {
    Start-Sleep -Milliseconds 500
    try {
        $h = Invoke-WebRequest -Uri $healthUrl -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
        if ($h.StatusCode -eq 200) { $ready = $true; break }
    } catch { }
}
if (-not $ready) {
    Write-Error "MCP server did not answer $healthUrl within 200s (port $Port)."
    $owner = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($owner) { Write-Output ("  port owner PID: " + $owner.OwningProcess) }
    Get-Content (Join-Path $Logs "startup-stage.json") -ErrorAction SilentlyContinue
    Get-Content (Join-Path $Logs "watchdog.err.log") -Tail 20 -ErrorAction SilentlyContinue
    exit 1
}

# --- resolve real PIDs -------------------------------------------------------
# WMI returns the PID of the cmd.exe wrapper, so resolve the real python PIDs.
# The socket owner is authoritative (CommandLine can be unreadable for SYSTEM
# processes); fall back to command-line matching only when nothing is listening.
$serverPid = $null
$listenOwner = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($listenOwner -and $listenOwner.OwningProcess) { $serverPid = [int]$listenOwner.OwningProcess }
if (-not $serverPid) {
    $serverPid = (Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
        Where-Object { Test-AgentScript $_.CommandLine 'server.py' } |
        Sort-Object CreationDate -Descending | Select-Object -First 1).ProcessId
}

$adminPid = $null
if ($AdminEnabled) {
    for ($i = 0; $i -lt 20; $i++) {
        if (Get-NetTCPConnection -LocalPort $AdminPort -State Listen -ErrorAction SilentlyContinue) { break }
        Start-Sleep -Milliseconds 300
    }
    $adminPid = (Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
        Where-Object { Test-AgentScript $_.CommandLine 'admin.py' } |
        Sort-Object CreationDate -Descending | Select-Object -First 1).ProcessId
}

$watchdogRealPid = (Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" -ErrorAction SilentlyContinue |
    Where-Object { Test-AgentScript $_.CommandLine 'watchdog.py' } |
    Sort-Object CreationDate -Descending | Select-Object -First 1).ProcessId
if ($watchdogRealPid) { $watchdogPid = $watchdogRealPid }

$tunnelPid = $null
if ($Mode -eq "cloudflare") {
    $tunnelPid = (Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.ParentProcessId -eq $watchdogPid } |
        Sort-Object CreationDate -Descending | Select-Object -First 1).ProcessId
}

# --- resolve the cloudflare quick-tunnel URL from the log --------------------
if ($Mode -eq "cloudflare") {
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Seconds 1
        $content = @()
        foreach ($f in $tunnelOffsets.Keys) {
            if (-not (Test-Path -LiteralPath $f)) { continue }
            $reader = $null
            try {
                $reader = [IO.StreamReader]::new([IO.File]::Open($f, 'Open', 'Read', 'ReadWrite'))
                $reader.BaseStream.Position = $tunnelOffsets[$f]
                $content += $reader.ReadToEnd().Split([char]10)
            } catch { continue } finally { if ($reader) { $reader.Dispose() } }
        }
        $match = $content | Select-String -Pattern 'https://[a-z0-9-]+\.trycloudflare\.com' | Select-Object -Last 1
        if ($match) {
            $publicUrl = ([regex]::Match($match.Line, 'https://[a-z0-9-]+\.trycloudflare\.com')).Value
            break
        }
    }
    if (-not $publicUrl) {
        Write-Error "Quick Tunnel address unavailable. Run .\start.ps1 -Stop to stop the background agent."
        exit 1
    }
}

# --- write the URL -----------------------------------------------------------
$baseUrl = if ($publicUrl) { $publicUrl } else { "http://127.0.0.1:$Port" }
$mcpUrl = "$baseUrl/mcp"
if ($publicUrl) {
    [System.IO.File]::WriteAllText($UrlFile, $mcpUrl, (New-Object System.Text.UTF8Encoding $false))
}

@{ watchdog_pid = $watchdogPid; server_pid = $serverPid; admin_pid = $adminPid; tunnel_pid = $tunnelPid;
   port = $Port; admin_port = $AdminPort; mode = $Mode; url = $publicUrl } |
    ConvertTo-Json | Set-Content -Path $StateFile -Encoding UTF8

Write-Output "===SUMMARY==="
Write-Output "Mode: $Mode"
Write-Output "Watchdog: running  PID=$watchdogPid"
Write-Output "MCP_Server: running  PID=$serverPid  port=$Port"
if ($AdminEnabled) { Write-Output "Admin_UI: running  PID=$adminPid  http://127.0.0.1:$AdminPort (localhost only)" }
if ($Mode -eq "cloudflare") { Write-Output "Tunnel: running  PID=$tunnelPid" }
Write-Output "PublicURL: $publicUrl"
Write-Output "MCP_Endpoint: $mcpUrl"
Write-Output "Health: $baseUrl/health"
Write-Output "Auth required (Bearer token)"
Write-Output "StateFile: $StateFile"
Write-Output "============="
