<#
.SYNOPSIS
    Starts Cybertron and opens its UI as a desktop app window.

.DESCRIPTION
    Reads %LOCALAPPDATA%\Cybertron\config.json (written by Install-Cybertron.ps1).
    WSL mode: boots the distribution, keeps it alive with a hidden
    "wsl --exec sleep infinity" process (WSL stops idle distributions otherwise),
    waits for the control server and opens the UI in an Edge/Chrome app window.
    SSH/VM mode: waits for the VM's control server and opens the UI.
    WSL mode also hands the distribution the key of its stored secrets (API keys,
    passwords), which Windows keeps encrypted for this Windows account.
    Cybertron has no login by default: the window opens straight into the grid
    and nothing has to be typed, on the first run or later. (Only a server
    switched to CYBERTRON_AUTH=password asks for a password; for that case the
    launcher still shows the setup token on first run.)
    Local LLM (only after windows\Setup-LocalLLM.ps1 was run): at every start the
    launcher points the name windows-host.cybertron.internal inside the
    distribution at the address this PC currently has there, so the provider
    keeps working when that address changes with a Windows restart.

    Works with Windows PowerShell 5.1 and is safe to run from a hidden window:
    problems are reported in message boxes.

.PARAMETER NoBrowser
    Start the VM side only (used by the optional sign-in autostart shortcut).
.PARAMETER Stop
    Stop the keep-alive process and shut the WSL distribution down.
.PARAMETER ShowToken
    Does nothing on a default installation except explain that there is no
    login. Only with CYBERTRON_AUTH=password on the server: show the setup token
    again.
#>
[CmdletBinding()]
param(
    [switch]$NoBrowser,
    [switch]$Stop,
    [switch]$ShowToken,
    [ValidateRange(5, 900)]
    [int]$TimeoutSeconds = 150
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
# wsl.exe prints UTF-16 unless this is set (old versions ignore it:
# Invoke-Captured copes with both).
$env:WSL_UTF8 = '1'

$AppDir = Join-Path $env:LOCALAPPDATA 'Cybertron'
$ConfigPath = Join-Path $AppDir 'config.json'
$KeepAlivePidFile = Join-Path $AppDir 'keepalive.pid'
# Written by Setup-LocalLLM.ps1 (absent unless the local LLM guide was run).
$LocalLlmStatePath = Join-Path $AppDir 'local-llm.json'

function Show-Message([string]$Text, [string]$Kind) {
    Write-Host $Text
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $icon = [System.Windows.Forms.MessageBoxIcon]::Information
        if ($Kind -eq 'error') { $icon = [System.Windows.Forms.MessageBoxIcon]::Error }
        [void][System.Windows.Forms.MessageBox]::Show($Text, 'Cybertron', [System.Windows.Forms.MessageBoxButtons]::OK, $icon)
    }
    catch {
        # No desktop session (for example a remote shell): the console text above is enough.
    }
}

function Invoke-Captured([string]$Exe, [string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = & $Exe @Arguments 2>&1
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
    $lines = @()
    foreach ($item in @($raw)) {
        if ($null -eq $item) { continue }
        $lines += ([string]$item).Replace([string][char]0, '').TrimEnd()
    }
    return New-Object PSObject -Property @{ Code = $code; Lines = $lines; Text = ($lines -join "`n") }
}

function Get-Setting($Object, [string]$Name, $Default) {
    if ($null -ne $Object) {
        $property = $Object.PSObject.Properties[$Name]
        if ($null -ne $property -and $null -ne $property.Value -and ([string]$property.Value) -ne '') {
            return $property.Value
        }
    }
    return $Default
}

function Read-GridConfig {
    $raw = $null
    if (Test-Path $ConfigPath) {
        try {
            $raw = (Get-Content -Path $ConfigPath -Raw) | ConvertFrom-Json
        }
        catch {
            throw "The settings file $ConfigPath is damaged. Run Install-Cybertron.ps1 again."
        }
    }
    $config = @{
        mode    = [string](Get-Setting $raw 'mode' 'wsl')
        distro  = [string](Get-Setting $raw 'distro' 'Cybertron')
        sshHost = [string](Get-Setting $raw 'sshHost' '')
        address = [string](Get-Setting $raw 'address' 'localhost')
        port    = [int](Get-Setting $raw 'port' 7717)
    }
    if ($config.mode -ne 'wsl' -and $config.mode -ne 'ssh') { throw "Unknown mode '$($config.mode)' in $ConfigPath." }
    if ($config.distro -notmatch '^[A-Za-z0-9._-]+$') { throw "Invalid distribution name in $ConfigPath." }
    if ($config.address -notmatch '^[A-Za-z0-9._:-]+$') { throw "Invalid address in $ConfigPath." }
    if ($config.port -lt 1 -or $config.port -gt 65535) { throw "Invalid port in $ConfigPath." }
    return $config
}

# GET <base>/api/auth -> parsed JSON, or $null when the server is not there yet.
function Get-GridAuth([string]$BaseUrl) {
    $response = $null
    try {
        $request = [System.Net.WebRequest]::Create($BaseUrl + '/api/auth')
        $request.Method = 'GET'
        $request.Timeout = 3000
        $request.ReadWriteTimeout = 3000
        $request.Proxy = $null
        $response = $request.GetResponse()
        $reader = New-Object System.IO.StreamReader($response.GetResponseStream())
        $text = $reader.ReadToEnd()
        $reader.Close()
        return ($text | ConvertFrom-Json)
    }
    catch {
        return $null
    }
    finally {
        if ($null -ne $response) { $response.Close() }
    }
}

# keepalive.pid: line 1 = process id, line 2 = the distribution it keeps alive
# (files written by older versions only have line 1).
function Read-KeepAliveRecord {
    $record = @{ id = 0; distro = '' }
    if (-not (Test-Path -LiteralPath $KeepAlivePidFile)) { return $record }
    $lines = @(Get-Content -LiteralPath $KeepAlivePidFile -ErrorAction SilentlyContinue)
    if ($lines.Count -ge 1) {
        $id = 0
        if ([int]::TryParse(([string]$lines[0]).Trim(), [ref]$id)) { $record.id = $id }
    }
    if ($lines.Count -ge 2) { $record.distro = ([string]$lines[1]).Trim() }
    return $record
}

# $true unless the command line is known and is not our keep-alive (the
# process id may have been reused by an unrelated wsl.exe).
function Test-KeepAliveCommandLine([string]$CommandLine) {
    if ($CommandLine -eq '') { return $true }
    return ($CommandLine -match 'sleep\s+infinity')
}

function Get-KeepAliveProcess {
    $record = Read-KeepAliveRecord
    if ($record.id -le 0) { return $null }
    $process = Get-Process -Id $record.id -ErrorAction SilentlyContinue
    if ($null -eq $process -or $process.ProcessName -ne 'wsl') { return $null }
    $commandLine = ''
    try {
        $info = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId=' + $record.id) -ErrorAction Stop
        if ($null -ne $info -and $null -ne $info.CommandLine) { $commandLine = [string]$info.CommandLine }
    }
    catch { }
    if (-not (Test-KeepAliveCommandLine $commandLine)) { return $null }
    return $process
}

# Does a running keep-alive have to be replaced? Yes when it belongs to another
# distribution, or when an old one-line pid file does not say which one.
function Test-KeepAliveStale([string]$RecordedDistro, [string]$Distro) {
    return ($RecordedDistro -eq '' -or $RecordedDistro -ine $Distro)
}

# WSL shuts a distribution down shortly after its last session ends, even with
# systemd services running. One hidden, idle session keeps the programs alive.
# It is started from Windows, so it does not depend on interop inside WSL.
function Start-KeepAlive([string]$Distro) {
    if ($null -ne (Get-KeepAliveProcess)) {
        if (-not (Test-KeepAliveStale (Read-KeepAliveRecord).distro $Distro)) { return }
        # Only the old keep-alive process is stopped; the other distribution
        # itself (and whatever runs in it) is left to WSL's normal idle handling.
        Stop-KeepAlive
    }
    if (-not (Test-Path -LiteralPath $AppDir)) { [void](New-Item -ItemType Directory -Path $AppDir -Force) }
    $process = Start-Process -FilePath 'wsl.exe' -ArgumentList ('-d ' + $Distro + ' --exec sleep infinity') -WindowStyle Hidden -PassThru
    Set-Content -LiteralPath $KeepAlivePidFile -Value @([string]$process.Id, $Distro) -Encoding ASCII
}

function Stop-KeepAlive {
    $process = Get-KeepAliveProcess
    if ($null -ne $process) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $KeepAlivePidFile -Force -ErrorAction SilentlyContinue
}

function Get-WslAddress([string]$Distro) {
    $result = Invoke-Captured 'wsl.exe' @('-d', $Distro, '--exec', 'hostname', '-I')
    if ($result.Code -ne 0) { return '' }
    foreach ($part in ($result.Text -split '\s+')) {
        if ($part -match '^\d{1,3}(\.\d{1,3}){3}$') { return $part }
    }
    return ''
}

# 'none' (no login: the default) or 'password', from the /api/auth answer.
# Servers older than the CYBERTRON_AUTH setting do not say: they have a login.
function Get-AuthMode($Auth) {
    $mode = [string](Get-Setting $Auth 'auth' 'password')
    if ($mode -eq 'none') { return 'none' }
    return 'password'
}

# Password mode only (never called for a server without a login).
function Get-SetupToken($Config) {
    if ($Config.mode -ne 'wsl') { return '' }
    $result = Invoke-Captured 'wsl.exe' @('-d', $Config.distro, '-u', 'root', '--exec', 'cat', '/etc/cybertron/setup-token')
    if ($result.Code -eq 0 -and $result.Lines.Count -gt 0) { return $result.Lines[0].Trim() }
    return ''
}

function Show-SetupToken($Config) {
    $token = Get-SetupToken $Config
    if ($token -ne '') {
        $copied = ''
        try {
            Set-Clipboard -Value $token
            $copied = "`n`nIt has been copied to the clipboard."
        }
        catch { }
        Show-Message ("Cybertron first-run setup`n`nSetup token:  $token`n`nPaste it on the setup page to choose your admin password.$copied") 'info'
    }
    else {
        $where = 'sudo cat /etc/cybertron/setup-token'
        if ($Config.sshHost -ne '') { $where = "ssh $($Config.sshHost) sudo cat /etc/cybertron/setup-token" }
        Show-Message ("Cybertron first-run setup`n`nThe setup page asks for a setup token. Read it from the VM with:`n`n  $where") 'info'
    }
}

function Find-AppBrowser {
    $candidates = @()
    $roots = @(${env:ProgramFiles(x86)}, $env:ProgramFiles, $env:LOCALAPPDATA)
    foreach ($root in $roots) {
        if ($root) { $candidates += (Join-Path $root 'Microsoft\Edge\Application\msedge.exe') }
    }
    foreach ($root in $roots) {
        if ($root) { $candidates += (Join-Path $root 'Google\Chrome\Application\chrome.exe') }
    }
    foreach ($name in @('msedge.exe', 'chrome.exe')) {
        foreach ($hive in @('HKCU:', 'HKLM:')) {
            $key = $hive + '\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\' + $name
            try {
                $value = (Get-Item -Path $key -ErrorAction Stop).GetValue('')
                if ($value) { $candidates += ([string]$value).Trim('"') }
            }
            catch { }
        }
    }
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path $candidate)) { return $candidate }
    }
    return ''
}

function Open-GridWindow([string]$Url) {
    $browser = Find-AppBrowser
    if ($browser -ne '') {
        # --app gives a chromeless window, like an installed desktop application.
        Start-Process -FilePath $browser -ArgumentList ('--app=' + $Url + ' --window-size=1600,1000')
    }
    else {
        Start-Process $Url
    }
}

function Wait-ForGrid($Config) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $addresses = @($Config.address)
    if ($Config.mode -eq 'wsl' -and $Config.address -eq 'localhost') { $addresses += '127.0.0.1' }
    $triedWslAddress = $false
    $started = Get-Date
    while ((Get-Date) -lt $deadline) {
        foreach ($address in $addresses) {
            $base = 'http://' + $address + ':' + $Config.port
            $auth = Get-GridAuth $base
            if ($null -ne $auth) {
                return @{ base = $base; auth = $auth }
            }
        }
        # localhost forwarding can be off (custom .wslconfig, VPNs): try the VM address too.
        # (It only answers there when the server was bound to more than loopback on purpose;
        # the default in WSL is 127.0.0.1.)
        if ($Config.mode -eq 'wsl' -and -not $triedWslAddress -and ((Get-Date) - $started).TotalSeconds -gt 8) {
            $triedWslAddress = $true
            $wslAddress = Get-WslAddress $Config.distro
            if ($wslAddress -ne '') { $addresses += $wslAddress }
        }
        Start-Sleep -Milliseconds 700
    }
    return $null
}

function Get-FailureHelp($Config) {
    $url = 'http://' + $Config.address + ':' + $Config.port + '/'
    if ($Config.mode -eq 'wsl') {
        $state = Invoke-Captured 'wsl.exe' @('-d', $Config.distro, '-u', 'root', '--exec', 'systemctl', 'is-active', 'cybertron.service')
        $detail = $state.Text.Trim()
        if ($detail -eq '') { $detail = 'unknown' }
        return (@(
            "Cybertron did not answer at $url within $TimeoutSeconds seconds.",
            '',
            "Service state inside $($Config.distro): $detail",
            '',
            'To look at the log, open PowerShell and run:',
            "  wsl -d $($Config.distro) -u root journalctl -u cybertron -n 50",
            '',
            'Cybertron listens on 127.0.0.1 inside WSL and Windows reaches it through WSL',
            'localhost forwarding. If you switched that off (localhostForwarding=false in',
            '%UserProfile%\.wslconfig), switch it back on and run "wsl --shutdown".',
            '',
            'Re-running Install-Cybertron.ps1 repairs a broken installation.'
        ) -join "`n")
    }
    return (@(
        "Cybertron did not answer at $url within $TimeoutSeconds seconds.",
        '',
        'Make sure the virtual machine is running and reachable from Windows',
        '(its address may have changed: re-run Install-Cybertron.ps1 -Mode ssh -SshHost user@new-address).',
        '',
        'Cybertron has no login; instead the VM only accepts connections from the addresses',
        'in CYBERTRON_ALLOW_FROM (this PC, as it was when Cybertron was installed). If the',
        'address of THIS PC changed, let it in again:',
        '  Install-Cybertron.ps1 -AllowFrom auto',
        'or, in the VM:',
        '  sudo bash /opt/cybertron/vm/provision.sh --skip-packages --allow-from <address of this PC>',
        '',
        'In the VM, check:  sudo systemctl status cybertron   and   sudo /opt/cybertron/vm/gridctl access'
    ) -join "`n")
}

# ---------------------------------------------------------------------------
# Local LLM on this PC (Setup-LocalLLM.ps1)
# ---------------------------------------------------------------------------

# "default via 172.30.96.1 dev eth0 ..." -> 172.30.96.1
function Get-DefaultGatewayFromRoute([string[]]$Lines) {
    foreach ($line in @($Lines)) {
        if ([string]$line -match '^\s*default\s+via\s+(\d{1,3}(\.\d{1,3}){3})\b') { return $Matches[1] }
    }
    return ''
}

# What Setup-LocalLLM.ps1 remembered, or $null when it was never run (or its
# file does not hold a name that is safe to write into /etc/hosts).
function Read-LocalLlmState {
    if (-not (Test-Path -LiteralPath $LocalLlmStatePath)) { return $null }
    try { $raw = (Get-Content -LiteralPath $LocalLlmStatePath -Raw) | ConvertFrom-Json }
    catch { return $null }
    $state = @{
        hostName = [string](Get-Setting $raw 'hostName' '')
        network  = [string](Get-Setting $raw 'network' '')
        gateway  = [string](Get-Setting $raw 'gateway' '')
        script   = [string](Get-Setting $raw 'scriptPath' 'Setup-LocalLLM.ps1')
    }
    if ($state.hostName -notmatch '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.internal$') { return $null }
    if ($state.network -ne 'nat' -and $state.network -ne 'mirrored') { return $null }
    return $state
}

# 'nat', 'mirrored', another word WSL reports, or '' when it does not say.
function Get-WslNetworkingMode([string]$Distro) {
    $result = Invoke-Captured 'wsl.exe' @('-d', $Distro, '-u', 'root', '--exec', 'wslinfo', '--networking-mode')
    if ($result.Code -eq 0) {
        foreach ($line in @($result.Lines)) {
            $word = ([string]$line).Trim().ToLower()
            if ($word -match '^[a-z]+$') { return $word }
        }
    }
    return ''
}

# Is the local LLM set-up still right for the network WSL has now? Returns ''
# or what to tell the user. The firewall rule only lets in the WSL network it
# was made for, so a changed network needs Setup-LocalLLM.ps1 once more.
function Get-LocalLlmAdvice($State, [string]$Network, [string]$Address) {
    $fix = "Run this once more (it only repairs what changed):`n`n  powershell -ExecutionPolicy Bypass -File `"$($State.script)`""
    if ($Network -ne $State.network) {
        return "Local LLM: WSL now uses the networking mode '$Network' (it was '$($State.network)' when the local LLM was set up), so the programs may not reach Ollama on this PC.`n`n$fix"
    }
    if ($Network -eq 'nat' -and $State.gateway -ne '' -and $Address -ne $State.gateway) {
        return "Local LLM: Windows gave the WSL network a new address ($Address instead of $($State.gateway)). The firewall rule that lets Cybertron reach Ollama on this PC was made for the old one, so the local model does not answer until the rule is renewed.`n`n$fix"
    }
    return ''
}

# Points the fixed host name of this PC (windows-host.cybertron.internal) at
# the address the PC has inside the distribution right now: 127.0.0.1 with
# mirrored WSL networking, the default gateway with NAT (it can change when
# Windows restarts, and WSL writes /etc/hosts anew at every start). Returns
# advice for the user, or ''.
function Update-LocalLlmHost($Config) {
    if ($Config.mode -ne 'wsl') { return '' }
    $state = Read-LocalLlmState
    if ($null -eq $state) { return '' }
    $network = Get-WslNetworkingMode $Config.distro
    if ($network -eq '') { $network = $state.network }
    $address = ''
    if ($network -eq 'mirrored') { $address = '127.0.0.1' }
    elseif ($network -eq 'nat') {
        $route = Invoke-Captured 'wsl.exe' @('-d', $Config.distro, '-u', 'root', '--exec', 'ip', '-4', 'route', 'show', 'default')
        if ($route.Code -eq 0) { $address = Get-DefaultGatewayFromRoute $route.Lines }
    }
    if ($address -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return (Get-LocalLlmAdvice $state $network $state.gateway) }
    $escaped = $state.hostName.Replace('.', '\.')
    # Two sed calls: drop the old line, then append the new one to the last line.
    [void](Invoke-Captured 'wsl.exe' @('-d', $Config.distro, '-u', 'root', '--exec', 'sed', '-i', ('/[[:space:]]' + $escaped + '$/d'), '/etc/hosts'))
    [void](Invoke-Captured 'wsl.exe' @('-d', $Config.distro, '-u', 'root', '--exec', 'sed', '-i', ('$s/$/\n' + $address + '\t' + $state.hostName + '/'), '/etc/hosts'))
    return (Get-LocalLlmAdvice $state $network $address)
}

# ---------------------------------------------------------------------------
# Use GPU (Cybertron-Gpu.ps1)
# ---------------------------------------------------------------------------

# The arguments for powershell.exe, '' when this installation has no GPU part or
# the grid is in a virtual machine of its own (its GPU is not this PC's).
function Get-GpuArguments($Config, [string]$Words) {
    $script = Join-Path $AppDir 'Cybertron-Gpu.ps1'
    if ($Config.mode -ne 'wsl' -or -not (Test-Path -LiteralPath $script)) { return '' }
    return ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $script + '" ' + $Words)
}

# The helper behind the switch in Settings. Started each time: a second one sees
# the first and ends at once, so exactly one runs.
function Start-GpuHelper($Config) {
    $arguments = Get-GpuArguments $Config '-Mode helper'
    if ($arguments -eq '') { return }
    Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList $arguments -WindowStyle Hidden
}

# Before the distribution is stopped: Use GPU off, its helper and jobs ended.
function Stop-GpuPart($Config) {
    $arguments = Get-GpuArguments $Config '-Mode end'
    if ($arguments -eq '') { return }
    Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList $arguments -WindowStyle Hidden -Wait
}

# ---------------------------------------------------------------------------
# The key of the stored secrets (SPEC section 4.7)
#
# It is kept here, encrypted by Windows (DPAPI) for this Windows account, as
# secrets-<distribution>-<key id>.key. The distribution has it in memory only,
# so it is handed over after every start, through a pipe: never as an argument,
# in the distribution's files, in a log or on the screen. In VM mode the VM
# has a key of its own.
# ---------------------------------------------------------------------------

$SecretsGridctl = '/opt/cybertron/vm/gridctl'

function ConvertFrom-HexText([string]$Text) {
    $bytes = New-Object byte[] ($Text.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($Text.Substring(2 * $i, 2), 16) }
    return , $bytes
}

function ConvertTo-HexText([byte[]]$Bytes) {
    return ([BitConverter]::ToString($Bytes)).Replace('-', '').ToLowerInvariant()
}

# The same as in vm/gridctl and server/cybertron/secretbox.py.
function Get-SecretsKeyId([string]$Key) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash([byte[]]([Text.Encoding]::ASCII.GetBytes('cybertron-key-id:') + (ConvertFrom-HexText $Key)))
    }
    finally { $sha.Dispose() }
    return (ConvertTo-HexText $digest).Substring(0, 16)
}

function Protect-SecretsKey([string]$Key) {
    Add-Type -AssemblyName System.Security
    $data = [Security.Cryptography.ProtectedData]::Protect((ConvertFrom-HexText $Key), [Text.Encoding]::ASCII.GetBytes('cybertron-secrets'), [Security.Cryptography.DataProtectionScope]::CurrentUser)
    return , $data
}

function Unprotect-SecretsKey([byte[]]$Data) {
    Add-Type -AssemblyName System.Security
    return (ConvertTo-HexText ([Security.Cryptography.ProtectedData]::Unprotect($Data, [Text.Encoding]::ASCII.GetBytes('cybertron-secrets'), [Security.Cryptography.DataProtectionScope]::CurrentUser)))
}

# The key files: of one distribution, or with one key id (the distribution may
# have been renamed since).
function Get-SecretsKeyFiles([string]$Distro, [string]$Id) {
    if (-not (Test-Path -LiteralPath $AppDir)) { return }
    $pattern = '^secrets-' + [regex]::Escape($Distro) + '-[0-9a-f]{16}\.key$'
    if ($Id -ne '') { $pattern = '^secrets-.+-' + $Id + '\.key$' }
    Get-ChildItem -LiteralPath $AppDir -Force | Where-Object { -not $_.PSIsContainer -and $_.Name -match $pattern } |
        Sort-Object -Property LastWriteTime -Descending | ForEach-Object { $_.FullName }
}

# The key in a file, or '' when Windows does not decrypt it (another account,
# a password that an administrator reset) or it is not the key it says it is.
function Read-SecretsKey([string]$Path) {
    try {
        $key = Unprotect-SecretsKey ([IO.File]::ReadAllBytes($Path))
        if ($key -cmatch '^[0-9a-f]{64}$' -and $Path.EndsWith('-' + (Get-SecretsKeyId $key) + '.key')) { return $key }
    }
    catch { }
    return ''
}

# Makes a key, stores it, and returns it only when it can be read back.
function New-SecretsKey([string]$Distro) {
    $bytes = New-Object byte[] 32
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) } finally { $random.Dispose() }
    $key = ConvertTo-HexText $bytes
    if (-not (Test-Path -LiteralPath $AppDir)) { [void](New-Item -ItemType Directory -Path $AppDir -Force) }
    $path = Join-Path $AppDir ('secrets-' + $Distro + '-' + (Get-SecretsKeyId $key) + '.key')
    [IO.File]::WriteAllBytes($path + '.new', (Protect-SecretsKey $key))
    Move-Item -LiteralPath ($path + '.new') -Destination $path
    if ((Read-SecretsKey $path) -cne $key) { throw 'the key could not be read back' }
    return $key
}

# Runs wsl.exe with $Text on its stdin and returns the exit code.
function Send-ToWsl([string]$Arguments, [string]$Text) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = 'wsl.exe'
    $info.Arguments = $Arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($info)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        $process.StandardInput.Write($Text + "`n")
        $process.StandardInput.Close()
        if (-not $process.WaitForExit(60000)) {
            $process.Kill()
            return -1
        }
        [void]$output.Result
        [void]$errors.Result
        return $process.ExitCode
    }
    finally { $process.Dispose() }
}

# The id of the key from a keystore that the grid has at the moment, or ''.
function Get-SecretsHostId([string]$Distro) {
    $answer = Invoke-Captured 'wsl.exe' @('-d', $Distro, '-u', 'root', '--exec', $SecretsGridctl, 'secrets-status')
    $line = @($answer.Lines | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
    if ($answer.Code -ne 0 -or $null -eq $line) { return '' }
    try { $id = [string](Get-Setting ($line | ConvertFrom-Json) 'host_id' '') } catch { return '' }
    if ($id -cnotmatch '^[0-9a-f]{16}$') { return '' }
    return $id
}

# Hands the key over when the grid needs it. Returns '' or what is wrong. The
# grid runs without the key too: its secrets stay encrypted, and the UI says so.
function Send-SecretsKey($Config) {
    if ($Config.mode -ne 'wsl') { return '' }
    $settingsHint = 'Settings > Stored secrets in Cybertron says what to do.'
    $answer = Invoke-Captured 'wsl.exe' @('-d', $Config.distro, '-u', 'root', '--exec', $SecretsGridctl, 'secrets-status')
    $line = @($answer.Lines | Where-Object { $_ -like '{*' }) | Select-Object -Last 1
    if ($answer.Code -ne 0 -or $null -eq $line) { return '' }      # an older grid
    try { $status = $line | ConvertFrom-Json } catch { return '' }
    $store = [string](Get-Setting $status 'store' '')
    if ($store -eq '' -or [bool](Get-Setting $status 'host' $false)) { return '' }
    $key = ''
    $made = $false
    if ($store -eq 'host') {
        # Only the key that the secrets were encrypted with: another one opens nothing.
        $id = [string](Get-Setting $status 'key_id' '')
        if ($id -cnotmatch '^[0-9a-f]{16}$') { return '' }
        $files = @(Get-SecretsKeyFiles $Config.distro $id)
        if ($files.Count -eq 0) { return "The key for Cybertron's stored API keys and passwords is not on this PC (for this Windows account), so they stay locked. Nothing was changed. $settingsHint" }
        foreach ($file in $files) { if ($key -eq '') { $key = Read-SecretsKey $file } }
        if ($key -eq '') { return "Windows did not decrypt the key for Cybertron's stored API keys and passwords, so they stay locked. Nothing was changed. $settingsHint" }
    }
    elseif ($store -eq 'local' -or $store -eq 'none') {
        # A key that was handed over and is not recorded yet: the secrets may depend on it already. Another one is only
        # used when the grid says that it can take the place of that one.
        $pending = [string](Get-Setting $status 'pending_id' '')
        if ($pending -cmatch '^[0-9a-f]{16}$') {
            $files = @(Get-SecretsKeyFiles $Config.distro $pending)
            foreach ($file in $files) { if ($key -eq '') { $key = Read-SecretsKey $file } }
            if ($key -eq '' -and -not [bool](Get-Setting $status 'replaceable' $false)) {
                return "The key for Cybertron's stored API keys and passwords is not on this PC (for this Windows account), or Windows did not decrypt it, so they stay locked. No other key was made. $settingsHint"
            }
        }
        $files = @(Get-SecretsKeyFiles $Config.distro '')
        foreach ($file in $files) { if ($key -eq '') { $key = Read-SecretsKey $file } }
        # Also when there is a file that Windows does not decrypt any more: the grid still has its own key, which
        # opens everything until it has taken over this one. The file is left alone.
        if ($key -eq '') {
            $key = New-SecretsKey $Config.distro
            $made = $true
        }
    }
    else { return "The grid's record of the key for its stored secrets is damaged. $settingsHint" }
    $code = Send-ToWsl ('-d ' + $Config.distro + ' -u root --exec ' + $SecretsGridctl + ' secrets-key') $key
    if ($code -eq 0) { return '' }
    # Started twice at the same moment, and the other one was faster: its key is the one that counts.
    $id = Get-SecretsHostId $Config.distro
    $own = Get-SecretsKeyId $key
    if ($id -ne '' -and $id -ne $own -and @(Get-SecretsKeyFiles $Config.distro $id).Count -gt 0) {
        if ($made) { Remove-Item -LiteralPath (Join-Path $AppDir ('secrets-' + $Config.distro + '-' + $own + '.key')) -Force -ErrorAction SilentlyContinue }
        return ''
    }
    return "The grid did not take the key for its stored secrets. They may stay locked. $settingsHint"
}

# Dot-sourcing (". .\Start-Cybertron.ps1") only loads the functions (tests).
if ($MyInvocation.InvocationName -eq '.') { return }

# Linux commands answer in UTF-8; there may be no console (hidden window).
try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false) } catch { }

try {
    $config = Read-GridConfig

    if ($Stop) {
        try { Stop-GpuPart $config } catch { Write-Host ('Use GPU could not be ended: ' + $_.Exception.Message) }
        Stop-KeepAlive
        if ($config.mode -eq 'wsl') {
            [void](Invoke-Captured 'wsl.exe' @('--terminate', $config.distro))
            Write-Host "Cybertron stopped ($($config.distro) terminated)."
        }
        else {
            Write-Host 'Nothing to stop on Windows in VM mode; shut the virtual machine down from its hypervisor.'
        }
        exit 0
    }

    if ($config.mode -eq 'wsl') {
        if (-not (Get-Command 'wsl.exe' -ErrorAction SilentlyContinue)) {
            throw 'wsl.exe was not found. Run Install-Cybertron.ps1 first.'
        }
        Start-KeepAlive $config.distro
    }

    $ready = Wait-ForGrid $config
    if ($null -eq $ready) {
        Show-Message (Get-FailureHelp $config) 'error'
        exit 1
    }

    $url = $ready.base + '/'
    # Never a reason not to start either: without it only the switch in Settings does not work.
    try { Start-GpuHelper $config } catch { Write-Host ('The helper of Use GPU did not start: ' + $_.Exception.Message) }
    $authMode = Get-AuthMode $ready.auth
    $setupRequired = [bool](Get-Setting $ready.auth 'setup_required' $false)
    # Never a reason not to start. The window shows the same while secrets are locked.
    try { $keyAdvice = [string](Send-SecretsKey $config) }
    catch { $keyAdvice = 'The key for the stored secrets was not handed to the grid: Windows did not store or return it.' }
    if ($keyAdvice -ne '') { Write-Host $keyAdvice }
    # Never a reason not to start: a problem here only affects the local model.
    $llmAdvice = ''
    try { $llmAdvice = [string](Update-LocalLlmHost $config) } catch { $llmAdvice = '' }
    if ($NoBrowser) {
        Write-Host "Cybertron is running at $url"
        if ($llmAdvice -ne '') { Write-Host $llmAdvice }
        exit 0
    }
    Open-GridWindow $url
    if ($llmAdvice -ne '') { Show-Message $llmAdvice 'info' }
    if ($authMode -eq 'none') {
        # No login: no token is read, shown or needed.
        if ($ShowToken) {
            Show-Message ("Cybertron has no login: there is no setup token and no password.`n`nThe window opens straight into the grid. (A password can be switched on in the VM with:  sudo bash /opt/cybertron/vm/provision.sh --skip-packages --auth password)") 'info'
        }
    }
    elseif ($setupRequired -or $ShowToken) {
        Show-SetupToken $config
    }
    exit 0
}
catch {
    Show-Message ("Cybertron could not start.`n`n" + $_.Exception.Message) 'error'
    exit 1
}
