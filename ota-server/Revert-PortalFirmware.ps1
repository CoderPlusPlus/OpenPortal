# Puts a Meta Portal+ on the firmware the update server offers, through the Portal's own update system.

[CmdletBinding()]
param(
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$UnusedArguments
)

$ErrorActionPreference = "Stop"

$script:RepoRoot         = Split-Path $PSScriptRoot -Parent
$script:OtaDir           = $PSScriptRoot
$script:ServerPy         = Join-Path $PSScriptRoot "server.py"
$script:ToolRoot         = Join-Path $script:RepoRoot "portal-root-kiosk-satellite-main"
$script:Provisioner      = Join-Path $script:ToolRoot "tools\provision_portal.py"
$script:DepsDir          = Join-Path $script:RepoRoot "deps"
$script:LogRoot          = "$env:LOCALAPPDATA\Temp\opencode\portal-revert"
$script:LogDir           = $null
$script:Serial           = ""
$script:PortalIp         = $null
$script:PythonExe        = "python"
$script:SdkRoot          = ""
$script:SessionStateFile = "$env:LOCALAPPDATA\OpenPortal\ota-session.json"
$script:GuardPackage     = "dev.portal.dnsguard"
$script:GuardStarted     = $false
$script:ServerProcess    = $null
$script:ServerOutLog     = $null
$script:ServerErrLog     = $null
$script:ServerOutOffset  = 0
$script:ServerErrOffset  = 0
$script:CleanedUp        = $false
$script:Reverted         = $false
$script:ExitCode         = 0

# The last line of the shared ADB hint: this script starts over rather than resuming.
$script:AdbHintNextRun   = "Then run Revert-PortalFirmware.cmd again; it starts from the beginning."

# The always-on VPN app this run found, and whether it has been changed: the
# setting is put back at the end, and an empty value means it was not set at all.
$script:AlwaysOnVpnBefore = ""
$script:AlwaysOnVpnSet    = $false

# The Private DNS mode this run found, and whether it turned the setting off: the
# setting is put back at the end, and this is the fallback when the saved settings
# file cannot be read.
$script:DnsModeBefore     = $null
$script:DnsSet            = $false

# The app-verification state this run found, read before the checklist app or the
# guard APK can turn it off, so the end of the run can put it back when no saved
# settings hold a state of their own.
$script:VerifierBefore    = $null

# True once this run owns the saved settings: it has written a new snapshot or
# kept one an earlier run left behind. The end of the run only puts settings back
# when it owns them, so a run that fails before that point leaves them alone.
$script:SessionStateInUse = $false

# True when the snapshot this run owns was written by an earlier run, so the
# values the end of the run puts back are the ones that run found, not ones this
# run found.
$script:SessionStateFromEarlierRun = $false

# The Portal's own update messages that mean the firmware is written and the
# Portal only has to be restarted.
$script:OtaReadyPatterns = @(
    '(?i)waiting to reboot',
    '(?i)ready to reboot',
    '(?i)reboot (is )?required',
    '(?i)update successfully (applied|installed)',
    '(?i)update complete',
    '(?i)(payload )?installation complete'
)

. (Join-Path $script:RepoRoot "tools\OpenPortalTools.ps1")

$null = New-LogDir

if ($UnusedArguments.Count -gt 0) {
    Write-Bad "This script takes no arguments. It was given: $($UnusedArguments -join ' ')"
    exit 1
}


# --- what the firmware file is called and what the server claims to offer ------

# The firmware file's name and the version the server says it is offering. The
# server itself is the authority, so these are read from it and only fall back to
# the values the server shipped with.
function Read-ServerConstants {
    param([string]$ServerPy)
    $result = [pscustomobject]@{
        FirmwareName   = "aloha-1041515800015050.zip"
        ClaimedVersion = [long]1041552900018051
    }
    if (-not (Test-Path -LiteralPath $ServerPy)) { return $result }
    $text = Get-Content -LiteralPath $ServerPy -Raw
    if ($text -match 'FIRMWARE_NAME\s*=\s*"([^"]+)"') { $result.FirmwareName = $Matches[1] }
    if ($text -match 'DEFAULT_CLAIMED_VERSION\s*=\s*(\d+)') { $result.ClaimedVersion = [long]$Matches[1] }
    return $result
}

# The build number inside a firmware file name such as aloha-1041515800015050.zip.
function Get-VersionFromFirmwareName {
    param([string]$Name)
    if ($Name -match '^aloha-(\d+)\.zip$') { return [long]$Matches[1] }
    return $null
}

# What to print when the firmware file is not in place. The user has to fetch it
# themselves, so this says where it goes and where to look for it.
function Get-FirmwareHelpLines {
    param([string]$Path, [string]$Name)
    return @(
        "",
        "It goes here, with this exact name:",
        "    $Path",
        "",
        "OpenPortal does not provide the firmware file. You can search archive.org for",
        "`"$Name`" to find it, then put the file in that folder and run this again."
    )
}


# --- versions ----------------------------------------------------------------

# "already" when the Portal is on the build the firmware file holds, "refuse" when
# the Portal is at or past the version the server claims, "ok" when it can go ahead.
function Get-VersionVerdict {
    param([long]$Current, [long]$Target, [long]$Claimed)
    if ($Current -eq $Target) { return "already" }
    if ($Current -ge $Claimed) { return "refuse" }
    return "ok"
}

function Get-PortalBuildVersion {
    $text = (Invoke-AdbQuiet shell getprop ro.build.version.incremental).Output.Trim()
    $value = [long]0
    if (-not [long]::TryParse($text, [ref]$value)) {
        throw "Could not read the Portal's build version (the Portal said '$text')."
    }
    return $value
}


# --- addresses ---------------------------------------------------------------

function Get-IPv4Octets {
    param([string]$Address)
    $parts = "$Address".Split(".")
    if ($parts.Count -ne 4) { return $null }
    $octets = @()
    foreach ($part in $parts) {
        $n = 0
        if (-not [int]::TryParse($part, [ref]$n)) { return $null }
        if ($n -lt 0 -or $n -gt 255) { return $null }
        $octets += $n
    }
    return $octets
}

# The four mask bytes for a network prefix length (24 -> 255.255.255.0).
function Get-NetworkMaskOctets {
    param([int]$PrefixLength)
    $octets = @(0, 0, 0, 0)
    for ($i = 0; $i -lt 4; $i++) {
        $bits = $PrefixLength - ($i * 8)
        if ($bits -ge 8) { $octets[$i] = 255 }
        elseif ($bits -le 0) { $octets[$i] = 0 }
        else { $octets[$i] = 256 - [int][Math]::Pow(2, 8 - $bits) }
    }
    return $octets
}

function Test-SameSubnet {
    param([string]$First, [string]$Second, [int]$PrefixLength)
    $a = Get-IPv4Octets -Address $First
    $b = Get-IPv4Octets -Address $Second
    if (-not $a -or -not $b) { return $false }
    if ($PrefixLength -lt 1 -or $PrefixLength -gt 32) { $PrefixLength = 24 }
    $mask = Get-NetworkMaskOctets -PrefixLength $PrefixLength
    for ($i = 0; $i -lt 4; $i++) {
        if (($a[$i] -band $mask[$i]) -ne ($b[$i] -band $mask[$i])) { return $false }
    }
    return $true
}

# The Portal's Wi-Fi address and network prefix, from "ip -4 addr show wlan0".
function Get-IPv4FromIpAddrText {
    param([string]$Text)
    if ("$Text" -match 'inet (\d+\.\d+\.\d+\.\d+)(?:/(\d+))?') {
        $prefix = 24
        if ($Matches[2]) { $prefix = [int]$Matches[2] }
        return [pscustomobject]@{ Address = $Matches[1]; PrefixLength = $prefix }
    }
    return $null
}

# This PC's own IPv4 addresses, leaving out the loopback and the self-assigned
# addresses Windows uses when nothing has given it one.
function Get-LocalIPv4Candidates {
    $found = @()
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
        if ($nic.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
        foreach ($unicast in $nic.GetIPProperties().UnicastAddresses) {
            if (-not $unicast.Address) { continue }
            if ($unicast.Address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { continue }
            $text = $unicast.Address.IPAddressToString
            if ($text -match '^(127\.|169\.254\.)') { continue }
            if ($found -notcontains $text) { $found += $text }
        }
    }
    return $found
}

# The PC's address that sits on the Portal's own network, or $null when the PC
# and the Portal are not on one network.
function Select-PcAddressForPortal {
    param([string]$PortalAddress, [int]$PrefixLength, [string[]]$Candidates)
    foreach ($candidate in $Candidates) {
        if (Test-SameSubnet -First $candidate -Second $PortalAddress -PrefixLength $PrefixLength) { return $candidate }
    }
    return $null
}

function Get-PortalWlanAddress {
    $out = (Invoke-AdbQuiet shell "ip -4 addr show wlan0").Output
    $wlan = Get-IPv4FromIpAddrText -Text $out
    if ($wlan) { $script:PortalIp = $wlan.Address }
    return $wlan
}

# The address a ping line says a name resolved to, or $null when it did not
# resolve at all.
function Get-PingAddress {
    param([string]$Output)
    if (-not $Output) { return $null }
    if ("$Output" -match 'PING\s+\S+\s+\((\d+\.\d+\.\d+\.\d+)\)') { return $Matches[1] }
    return $null
}


# --- the Private DNS setting this run found ----------------------------------

# One Android setting, read through adb. A failed read is an error here: it must
# not be saved as if it were the device's own value.
function Get-PortalSetting {
    param([string]$Namespace, [string]$Name)
    $r = Invoke-AdbQuiet shell "settings get $Namespace $Name"
    if ($r.Code -ne 0) {
        throw "Could not read the Portal's $Namespace setting '$Name' (adb said: $($r.Output))."
    }
    return $r.Output
}

# Kept so the end of the run can put the setting back. The specifier is recorded
# but never changed, so restoring the mode is all that is needed. The always-on
# VPN app is recorded too, because the run makes the guard that app for a while.
function Save-SessionState {
    param([string]$Mode, [string]$Specifier, [string]$AlwaysOnVpn = "", $Verifier = $null)
    $state = [ordered]@{
        schema            = 3
        created_at        = (Get-Date -Format o)
        mode              = $Mode
        specifier         = $Specifier
        always_on_vpn_app = $AlwaysOnVpn
        verifier          = $Verifier
        restored          = $false
    }
    New-Item -ItemType Directory -Force -Path (Split-Path $script:SessionStateFile -Parent) | Out-Null
    $json = ($state | ConvertTo-Json -Depth 4) + [Environment]::NewLine
    [IO.File]::WriteAllText($script:SessionStateFile, $json, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "Private DNS setting saved: $script:SessionStateFile"
}

function Read-SessionState {
    if (-not (Test-Path -LiteralPath $script:SessionStateFile)) { return $null }
    try { return (Get-Content -LiteralPath $script:SessionStateFile -Raw | ConvertFrom-Json) } catch { return $null }
}

function Mark-SessionStateRestored {
    $state = Read-SessionState
    if (-not $state) { return }
    $state.restored = $true
    $json = ($state | ConvertTo-Json -Depth 4) + [Environment]::NewLine
    [IO.File]::WriteAllText($script:SessionStateFile, $json, (New-Object System.Text.UTF8Encoding($false)))
}


# --- Meta's app verifier ------------------------------------------------------

# The app-verification state this run changes to install the guard APK. Meta's
# verifier rejects every app not signed by Facebook, so the install needs it off.
function Get-AppVerifierState {
    $state = [ordered]@{
        package_verifier_enable      = (Get-PortalSetting -Namespace "global" -Name "package_verifier_enable")
        verifier_verify_adb_installs = (Get-PortalSetting -Namespace "global" -Name "verifier_verify_adb_installs")
    }
    $package = Get-AppVerifierPackageState
    $state.app_verifier_present  = $package.Present
    $state.app_verifier_disabled = $package.Disabled
    return $state
}

# Puts the state Get-AppVerifierState read back. A setting that was not set is
# deleted again rather than written, so the Portal is left as this run found it.
function Restore-AppVerifier {
    param($State)
    $failures = @()
    foreach ($entry in @(
        @{ Name = "package_verifier_enable";      Value = "$($State.package_verifier_enable)" },
        @{ Name = "verifier_verify_adb_installs"; Value = "$($State.verifier_verify_adb_installs)" }
    )) {
        if (-not $entry.Value -or $entry.Value -eq "null") {
            $r = Invoke-AdbQuiet shell "settings delete global $($entry.Name)"
        } else {
            $r = Invoke-AdbQuiet shell "settings put global $($entry.Name) $($entry.Value)"
        }
        if ($r.Code -ne 0) {
            $failures += "$($entry.Name): $($r.Output)"
        }
    }
    if ($State.app_verifier_present) {
        if ($State.app_verifier_disabled) {
            $r = Invoke-AdbQuiet shell "pm disable-user --user 0 com.facebook.appverifier"
        } else {
            $r = Invoke-AdbQuiet shell "pm enable --user 0 com.facebook.appverifier"
        }
        if ($r.Code -ne 0) {
            $failures += "com.facebook.appverifier: $($r.Output)"
        }
    }
    if ($failures.Count -gt 0) {
        throw ($failures -join "; ")
    }
}


# --- the DNS guard on the Portal ---------------------------------------------

# Start the guard pointed at this PC and wait for its tunnel. The first start
# needs the one-time VPN consent, so the Portal shows a system dialog: tap it
# here when it can be found, and tell the user when it cannot.
function Start-GuardRedirect {
    param([string]$Target, [int]$TimeoutSeconds = 120)
    $null = Invoke-AdbQuiet shell "am start -n dev.portal.dnsguard/.MainActivity --es mode redirect --es target $Target --ez start true"
    # The guard's own screen comes up with it; the checklist goes back over the top
    # of it, and stays there while this waits.
    Update-SetupScreen
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $told = $false
    while ($true) {
        if ((Test-DnsGuardRunning) -and (Test-DnsGuardTunnel)) { return $true }
        if (Tap-VpnConsentDialog) {
            Write-Notice "Tapped Allow on the Portal's VPN connection request."
        } elseif (-not $told) {
            Write-Notice "If the Portal is showing a 'Connection request' dialog, tap Allow (or OK) on it now."
            $told = $true
        }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Seconds 5
    }
}

# True while the Portal resolves an update name to this PC, which is what proves
# the guard is answering in redirect mode.
function Wait-RedirectToPc {
    param([string]$Target, [int]$TimeoutSeconds = 60)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($true) {
        $resolved = Get-PingAddress -Output (Invoke-AdbQuiet shell "ping -c 1 -W 2 graph.facebook.com").Output
        if ($resolved -eq $Target) { return $true }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Seconds 5
    }
}

# The guard's own stop path: stopping the service from here would leave the VPN
# running, so the app is asked to stop it.
function Stop-Guard {
    $null = Invoke-AdbQuiet shell "am start -n dev.portal.dnsguard/.MainActivity --es mode allow --ez stop true"
}

# The guard's tunnel, read from the Portal: "up" while tun0 is there, "gone" when the
# Portal answered and has no tun0, "unknown" when the Portal did not answer at all.
function Get-GuardTunnelState {
    $r = Invoke-AdbQuiet shell "ip link"
    if ($r.Code -ne 0) { return "unknown" }
    if ($r.Output -match '(?m)^\d+:\s+tun0:') { return "up" }
    return "gone"
}

# Waits for the guard's tunnel to go away. "gone" only when a read from the Portal
# showed no tun0; "up" or "unknown" when the wait ran out.
function Wait-GuardTunnelGone {
    param([int]$TimeoutSeconds = 60)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($true) {
        $state = Get-GuardTunnelState
        if ($state -eq "gone") { return "gone" }
        if ((Get-Date) -ge $deadline) { return $state }
        Start-Sleep -Seconds 3
    }
}


# --- the update server -------------------------------------------------------

# New complete lines written to a file since the last read. A line that is not
# finished yet is left for the next read. The offset counts bytes, not
# characters, so a line holding a non-ASCII character cannot put it behind the
# file and make the next read see half a line.
function Read-NewLogLines {
    param([string]$Path, [ref]$Offset)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return @() }
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
        if ($fs.Length -lt $Offset.Value) { $Offset.Value = 0 }
        $fs.Seek([long]$Offset.Value, [IO.SeekOrigin]::Begin) | Out-Null
        $count = [int]($fs.Length - $fs.Position)
        if ($count -le 0) { return @() }
        $buffer = New-Object byte[] $count
        $read = 0
        while ($read -lt $count) {
            $n = $fs.Read($buffer, $read, $count - $read)
            if ($n -le 0) { break }
            $read += $n
        }
        $cut = [Array]::LastIndexOf($buffer, [byte]10, $read - 1, $read)
        if ($cut -lt 0) { return @() }
        $Offset.Value = $Offset.Value + $cut + 1
        $block = [Text.Encoding]::UTF8.GetString($buffer, 0, $cut)
        # A file written on Windows ends its lines with CR LF, so the last line
        # of a read can still carry its CR.
        return @($block -split "`r?`n" | ForEach-Object { if ($_.EndsWith("`r")) { $_.Substring(0, $_.Length - 1) } else { $_ } })
    } finally { $fs.Dispose() }
}

# Run server.py next to this script; its output goes to the console through the
# two log files, and the process is remembered so it can be stopped at the end.
function Start-OtaServer {
    $dir = Join-Path $script:LogDir "server"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $script:ServerOutLog = Join-Path $dir "server-out.log"
    $script:ServerErrLog = Join-Path $dir "server-err.log"
    $script:ServerOutOffset = 0
    $script:ServerErrOffset = 0
    $script:ServerProcess = Start-Process -FilePath $script:PythonExe -ArgumentList "server.py" `
        -WorkingDirectory $script:OtaDir -NoNewWindow -PassThru `
        -RedirectStandardOutput $script:ServerOutLog -RedirectStandardError $script:ServerErrLog
    Write-Host "Update server started (process $($script:ServerProcess.Id))."
}

function Stop-OtaServerProcess {
    $proc = $script:ServerProcess
    if (-not $proc) { return }
    if (-not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        $null = $proc.WaitForExit(10000)
    }
    $script:ServerProcess = $null
}

# Wait for the server's startup line. $false means it stopped instead.
function Wait-OtaServerReady {
    param([int]$TimeoutSeconds = 120)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $told = $false
    while ($true) {
        foreach ($line in (Read-NewLogLines -Path $script:ServerOutLog -Offset ([ref]$script:ServerOutOffset))) {
            Write-Host "  server: $line"
            if ($line -match 'ota server on ') { return $true }
        }
        foreach ($line in (Read-NewLogLines -Path $script:ServerErrLog -Offset ([ref]$script:ServerErrOffset))) {
            Write-Host "  server: $line" -ForegroundColor Red
        }
        if ($script:ServerProcess.HasExited) { return $false }
        if (-not $told) {
            Write-Notice "Waiting for the update server (it reads the firmware file first, which can take a moment)."
            $told = $true
        }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Seconds 2
    }
}


# --- watching the Portal work -------------------------------------------------

# The Portal's boot id: a new random value at every boot, so a change proves a
# restart. The read is retried and checked, because adb can answer with an error
# while the Portal is starting up.
function Get-PortalBootId {
    param([int]$TimeoutSeconds = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($true) {
        $r = Invoke-AdbQuiet shell cat /proc/sys/kernel/random/boot_id
        $id = $r.Output.Trim()
        if ($r.Code -eq 0 -and $id -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
            return $id
        }
        if ((Get-Date) -ge $deadline) { return $null }
        Start-Sleep -Seconds 2
    }
}

# Waits out a restart of the Portal. "restarted" means it is back on a new boot,
# "back" means it answered again without having restarted, "gone" means it never
# came back. A boot id that could not be read proves nothing, so it is retried.
function Wait-PortalRestart {
    param([string]$PreviousBootId, [int]$TimeoutSeconds = 300)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $state = (Invoke-AdbQuiet get-state).Output
        if ($state -eq "device") {
            $id = Get-PortalBootId -TimeoutSeconds 5
            if ($id) {
                if ($id -ne $PreviousBootId) {
                    if ((Invoke-AdbQuiet shell getprop sys.boot_completed).Output -eq "1") { return "restarted" }
                } else {
                    return "back"
                }
            }
        }
        Start-Sleep -Seconds 3
    }
    return "gone"
}

# Restart the Portal and wait for it to come back on a new boot. The only restart this
# script makes is the checklist's own finish step, which the screen already shows as the
# step that is running, so the count carries no reason line and keeps its short count.
function Restart-Portal {
    $bootId = Get-PortalBootId
    if (-not $bootId) {
        throw ("Could not read the Portal's boot id, so this script cannot tell a restart from the " +
               "Portal simply answering again. Restart the Portal by hand; the $script:FirmwareWord " +
               "firmware is already prepared and finishes installing on that restart.")
    }
    Show-SetupScreenCountdown
    $null = Invoke-AdbQuiet shell reboot
    $downDeadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $downDeadline) {
        if ((Invoke-AdbQuiet get-state).Output -ne "device") { break }
        Start-Sleep -Seconds 2
    }
    $outcome = Wait-PortalRestart -PreviousBootId $bootId -TimeoutSeconds 300
    if ($outcome -eq "restarted") { Show-SetupScreen }
    return $outcome
}

# Watch the server and the Portal until the update says it is ready or the
# Portal restarts itself. Returns what happened.
function Watch-OtaProgress {
    param([long]$FirmwareBytes, [int]$TimeoutSeconds = 1800)
    $started = Get-Date
    $deadline = $started.AddSeconds($TimeoutSeconds)
    $bootId = Get-PortalBootId
    if (-not $bootId) {
        throw ("Could not read the Portal's boot id, so this script cannot tell whether the Portal " +
               "restarts while it works. Run this script again.")
    }
    $seenLog = New-Object 'System.Collections.Generic.HashSet[string]'
    $sawManifest = $false
    $sawDownload = $false
    $lastPercent = -1
    # The byte the request being answered starts at, how much of the file has
    # arrived, and whether that request runs to the end of the file. A request
    # moves the count when it starts at or behind what has arrived, or when it
    # runs to the end: a resumed download asks for the rest of the file from where
    # the client's part file ends. A closed range that starts past the count is a
    # look at those bytes, not the download.
    $rangeStart = [long]0
    $rangeToEnd = $false
    $covered = [long]0
    $installShown = $false
    $lastInstallText = ""
    $lastStatus = Get-Date
    $ready = $false
    $rebooted = $false
    while ($true) {
        foreach ($line in (Read-NewLogLines -Path $script:ServerOutLog -Offset ([ref]$script:ServerOutOffset))) {
            if ($line -match 'MITM GET /(mobile_release_updates|firmware_ota_update)') {
                if (-not $sawManifest) {
                    Write-Host "  The Portal asked this PC for the update list."
                    $sawManifest = $true
                }
            } elseif ($line -match 'MITM GET /old-ota\.zip') {
                if (-not $sawDownload) {
                    Write-Host "  The Portal started downloading the firmware."
                    $sawDownload = $true
                }
                $rangeStart = [long]0
                $rangeToEnd = $false
                $rangeNumber = [long]0
                if (($line -match 'range=bytes=(\d+)-(\d*)$') -and [long]::TryParse($Matches[1], [ref]$rangeNumber)) {
                    $rangeStart = $rangeNumber
                    $rangeToEnd = -not $Matches[2]
                } elseif (($line -match 'range=bytes=-(\d+)') -and [long]::TryParse($Matches[1], [ref]$rangeNumber)) {
                    $rangeStart = $FirmwareBytes - $rangeNumber
                    if ($rangeStart -lt 0) { $rangeStart = [long]0 }
                }
            } elseif ($line -match 'sending the whole file') {
                # A range the server will not honour is answered with the whole
                # file, so this request starts at the beginning whatever it asked.
                $rangeStart = [long]0
                $rangeToEnd = $false
            } elseif ($line -match 'zip send aborted') {
                $rangeStart = [long]0
                $rangeToEnd = $false
            } elseif ($line -match 'SENT old-ota\.zip (\d+)/') {
                if ($FirmwareBytes -gt 0 -and ($rangeStart -le $covered -or $rangeToEnd)) {
                    $offset = [long]$Matches[1]
                    if ($offset -gt $covered) { $covered = $offset }
                    $percent = [int](100 * $covered / $FirmwareBytes)
                    if ($percent -gt $lastPercent) {
                        Write-Host ("  Firmware download: {0}%" -f $percent)
                        $lastPercent = $percent
                        Set-OtaScreenProgress -Text "Firmware download: $percent%"
                    }
                }
            } elseif ($line -match 'SERVED old-ota\.zip (\d+)-(\d+) \((\d+) bytes\)') {
                if ($FirmwareBytes -gt 0 -and ([long]$Matches[1] -le $covered -or $rangeToEnd)) {
                    $end = [long]$Matches[2]
                    if (($end + 1) -gt $covered) { $covered = $end + 1 }
                    $percent = [int](100 * $covered / $FirmwareBytes)
                    if ($percent -gt $lastPercent) {
                        Write-Host ("  Firmware download: {0}%" -f $percent)
                        $lastPercent = $percent
                        Set-OtaScreenProgress -Text "Firmware download: $percent%"
                    }
                }
                $rangeStart = [long]0
                $rangeToEnd = $false
            } elseif ($line -match 'SERVED old-ota\.zip') {
                $rangeStart = [long]0
                $rangeToEnd = $false
            } elseif ($line -match '(?i)error|fail|rejected') {
                Write-Host "  server: $line" -ForegroundColor Red
            }
        }
        if ($lastPercent -ge 100 -and -not $installShown) {
            $installShown = $true
            Write-Host "  Firmware installing..."
            Set-SetupScreenStep -Phase 7 -Key "download" -State "done"
            Set-SetupScreenStep -Phase 7 -Key "install" -State "active"
            Set-OtaScreenProgress -Text "Firmware installing..."
        }
        foreach ($line in (Read-NewLogLines -Path $script:ServerErrLog -Offset ([ref]$script:ServerErrOffset))) {
            Write-Host "  server: $line" -ForegroundColor Red
        }

        $printed = 0
        $log = (Invoke-AdbQuiet shell "logcat -d -t 400 -s otad:V update_engine:V").Output
        foreach ($line in ("$log" -split "`r?`n")) {
            $line = $line.TrimEnd()
            if (-not $line) { continue }
            if (-not $seenLog.Add($line)) { continue }
            if ($printed -lt 12) {
                Write-Host "  portal: $line"
                $printed++
            }
            foreach ($pattern in $script:OtaReadyPatterns) {
                if ($line -match $pattern) { $ready = $true }
            }
            if ($line -match 'status_code: UPDATE_STATUS_(\w+).*smart progress: ([0-9.]+)') {
                $stage = switch ($Matches[1]) {
                    "DOWNLOADING" { "installing" }
                    "VERIFYING"   { "verifying" }
                    "FINALIZING"  { "finalizing" }
                    default       { "" }
                }
                if ($stage) {
                    $percent = [int]([double]$Matches[2] * 100)
                    $text = "Firmware $stage... $percent%"
                    if ($text -ne $lastInstallText) {
                        $lastInstallText = $text
                        Set-OtaScreenProgress -Text $text
                    }
                }
            }
        }

        if ($ready) {
            Set-SetupScreenStep -Phase 7 -Key "install" -State "done"
            Set-SetupScreenStep -Phase 7 -Key "finish" -State "active"
            break
        }

        if ((Invoke-AdbQuiet get-state).Output -ne "device") {
            Write-Notice "The Portal is not answering over ADB right now."
            $outcome = Wait-PortalRestart -PreviousBootId $bootId -TimeoutSeconds 300
            if ($outcome -eq "restarted") {
                Write-Notice "The Portal restarted on its own."
                Show-SetupScreen
                $rebooted = $true
                break
            }
            if ($outcome -eq "gone") {
                Write-AdbRecoveryHint -NextRun $script:AdbHintNextRun
                throw "The Portal did not come back. Leave it switched on and connected, then run this script again."
            }
            Write-Notice "The Portal is answering again; carrying on."
        }

        if ((Get-Date) -ge $deadline) { break }
        if (((Get-Date) - $lastStatus).TotalSeconds -ge 30) {
            $note = if ($lastPercent -ge 0) { " - firmware download $lastPercent%" } else { "" }
            Write-Host ("  Still working ({0:N0} minutes so far){1}." -f ((Get-Date) - $started).TotalMinutes, $note)
            $lastStatus = Get-Date
        }
        Start-Sleep -Seconds 10
    }
    return [pscustomobject]@{ Ready = $ready; Rebooted = $rebooted }
}


# --- the checklist on the Portal's screen -------------------------------------

# The sentence the install step carries while the update is applied; the wait loop
# puts the live install progress after it.
$script:OtaWaitDetail = "The Portal must not be used until this finishes."

# The reason a run stopped, kept so the Portal's screen can be settled with it after
# the cleanup has put the Portal's own screens back.
$script:ScreenFailure = ""

# True once the run has taken the screen away itself, so the end of the run knows the
# screen is already settled.
$script:ScreenSettled = $false

# Starts a phase: prints its heading, ticks off the phase that just finished on the
# Portal's checklist, marks this phase's step as the one running now, and brings
# the checklist back to the front.
function Start-OtaPhase {
    param([int]$Number)
    $phase = @($script:OtaPhaseCatalogue | Where-Object { $_.n -eq $Number })[0]
    Write-Phase $phase.label
    Complete-SetupScreenPhase
    Start-SetupScreenPhase $Number
    Update-SetupScreen
}

# Puts the given progress sentence after the running step's own detail, so the screen
# keeps saying what that step does while it shows how far the long wait has got.
function Set-OtaScreenProgress {
    param([string]$Text)
    $active = Get-SetupScreenActiveStep
    if (-not $active) { return }
    $own = $script:OtaStepDetail[$active.Key]
    $active.Detail = "$own  $Text"
    Update-SetupScreen
}

# The Portal's checklist when a run works: the last step is marked done and the
# screen is taken away, so the Portal goes back to its normal screen.
function Complete-OtaScreen {
    foreach ($phase in $script:SetupScreenSteps) {
        $items = if ($phase.Items.Count -gt 0) { $phase.Items } else { @($phase) }
        foreach ($step in $items) {
            if ($step.State -eq "active") { $step.State = "done" }
        }
    }
    $script:ScreenSettled = $true
    Complete-SetupScreen
}


# --- the end of every run ------------------------------------------------------

# Stop what this run started, in the order that keeps the Portal working: the
# guard first (so the Portal's own lookups work again), then the settings it
# changed, then the update server.
function Invoke-Cleanup {
    if ($script:CleanedUp) { return }
    $script:CleanedUp = $true
    $didSomething = $false

    if ($script:GuardStarted) {
        try {
            Write-Notice "Stopping the DNS guard on the Portal."
            Stop-Guard
            $tunnel = Wait-GuardTunnelGone -TimeoutSeconds 60
            if ($tunnel -eq "gone") {
                Write-Ok "The DNS guard is stopped."
            } elseif ($tunnel -eq "up") {
                Write-Bad ("The DNS guard is still running. Run this script again; if it keeps coming " +
                           "back, turn off 'Always-on VPN' for it in the Portal's settings and restart " +
                           "the Portal. You can also disconnect the VPN in the Portal's settings.")
            } else {
                Write-Bad ("The Portal did not answer over ADB, so this run cannot tell whether the DNS " +
                           "guard stopped. When the Portal is back, check the guard's VPN in the Portal's " +
                           "settings and turn it off there if it is still connected.")
            }
        } catch {
            Write-Bad "Could not stop the DNS guard: $($_.Exception.Message)"
        }
        # Leave the guard's status screen so the Portal returns to its home screen.
        $null = Invoke-AdbQuiet shell input keyevent KEYCODE_HOME
        $didSomething = $true
    }

    $saved = Read-SessionState
    $settingsPutBack = $true

    $dnsRestore = $null
    $dnsFoundThisRun = $true
    if ($saved -and $script:SessionStateInUse -and $saved.PSObject.Properties["mode"]) {
        $dnsRestore = "$($saved.mode)"
        if ($dnsRestore -eq "null") { $dnsRestore = "" }
        $dnsFoundThisRun = -not $script:SessionStateFromEarlierRun
    } elseif ($script:DnsSet) {
        # The saved settings file is gone or unreadable, so the mode this run read
        # before it turned the setting off goes back instead.
        $dnsRestore = $script:DnsModeBefore
        if ($dnsRestore -eq "null") { $dnsRestore = "" }
    }
    if ($null -ne $dnsRestore) {
        $dnsWas = if ($dnsRestore) { "'$dnsRestore'" } else { "not set" }
        try {
            if ($dnsRestore) {
                Write-Notice "Putting the Portal's Private DNS setting back to '$dnsRestore'."
                $r = Invoke-AdbQuiet shell "settings put global private_dns_mode $dnsRestore"
            } else {
                $dnsFoundBy = if ($dnsFoundThisRun) { "this run" } else { "an earlier run" }
                Write-Notice "Removing the Portal's Private DNS setting ($dnsFoundBy found it not set)."
                $r = Invoke-AdbQuiet shell "settings delete global private_dns_mode"
            }
            if ($r.Code -ne 0) {
                throw $r.Output
            }
            if ($dnsRestore) {
                Write-Ok "Private DNS is back to '$dnsRestore'."
            } elseif ($dnsFoundThisRun) {
                Write-Ok "The Portal's Private DNS setting is back the way this run found it."
            } else {
                Write-Ok "The Portal's Private DNS setting is back the way an earlier run found it."
            }
        } catch {
            $settingsPutBack = $false
            Write-Bad ("Could not put the Portal's Private DNS setting back (it was $dnsWas). " +
                       "Set it by hand on the Portal under Settings -> Network -> Private DNS.")
        }
        $didSomething = $true
    }

    $vpnRestore = $null
    $vpnFoundThisRun = $true
    if ($saved -and $script:SessionStateInUse -and $saved.PSObject.Properties["always_on_vpn_app"]) {
        $vpnRestore = "$($saved.always_on_vpn_app)"
        if ($vpnRestore -eq "null") { $vpnRestore = "" }
        $vpnFoundThisRun = -not $script:SessionStateFromEarlierRun
    } elseif ($script:AlwaysOnVpnSet) {
        $vpnRestore = $script:AlwaysOnVpnBefore
    }
    if ($null -ne $vpnRestore) {
        try {
            if ($vpnRestore) {
                Write-Notice "Putting the Portal's always-on VPN setting back to '$vpnRestore'."
                $r = Invoke-AdbQuiet shell "settings put secure always_on_vpn_app $vpnRestore"
            } else {
                Write-Notice "Removing the Portal's always-on VPN setting."
                $r = Invoke-AdbQuiet shell "settings delete secure always_on_vpn_app"
            }
            if ($r.Code -ne 0) {
                throw $r.Output
            }
            if ($vpnFoundThisRun) {
                Write-Ok "The Portal's always-on VPN setting is back the way this run found it."
            } else {
                Write-Ok "The Portal's always-on VPN setting is back the way an earlier run found it."
            }
        } catch {
            $settingsPutBack = $false
            Write-Bad ("Could not put the Portal's always-on VPN setting back. Set it by hand on the Portal " +
                       "under Settings -> Network -> VPN.")
        }
        $didSomething = $true
    }

    $verifierRestore = $null
    $verifierFoundThisRun = $true
    if ($saved -and $script:SessionStateInUse) {
        if ($saved.PSObject.Properties["verifier"]) {
            $verifierRestore = $saved.verifier
            $verifierFoundThisRun = -not $script:SessionStateFromEarlierRun
        }
        if (-not $verifierRestore) {
            # A snapshot written before the verifier state was recorded holds nothing
            # of the user's to put back, so the state this run read at the start goes
            # back instead.
            Write-Bad ("The settings an earlier run saved do not include the app verification state, " +
                       "so the Portal's own setting from before that run cannot be put back. The " +
                       "state this run found is put back instead. On a Portal that OpenPortal set " +
                       "up, app verification is off on purpose.")
            $verifierRestore = $script:VerifierBefore
            $verifierFoundThisRun = $true
        }
    } elseif ($script:VerifierBefore) {
        $verifierRestore = $script:VerifierBefore
    }
    if ($verifierRestore) {
        try {
            Write-Notice "Putting the Portal's app verification settings back."
            Restore-AppVerifier -State $verifierRestore
            if ($verifierFoundThisRun) {
                Write-Ok "The Portal's app verification settings are back the way this run found them."
            } else {
                Write-Ok "The Portal's app verification settings are back the way an earlier run found them."
            }
        } catch {
            $settingsPutBack = $false
            Write-Bad ("Could not put the Portal's app verification settings back: $($_.Exception.Message) " +
                       "Run this script again to try again.")
        }
        $didSomething = $true
    }

    if ($saved -and $script:SessionStateInUse -and $settingsPutBack) {
        try {
            Mark-SessionStateRestored
        } catch {
            Write-Bad "Could not update the saved settings file: $($_.Exception.Message)"
        }
    }

    if ($script:ServerProcess) {
        try {
            Write-Notice "Stopping the update server."
            Stop-OtaServerProcess
            Write-Ok "The update server is stopped."
        } catch {
            Write-Bad "Could not stop the update server: $($_.Exception.Message)"
        }
        $didSomething = $true
    }

    if ($didSomething) { Write-Host "" }
}


# ------------------------------- run -----------------------------------------

if (-not (Confirm-RiskWarning)) {
    Write-Host "`nExiting at your request. Nothing was changed." -ForegroundColor Yellow
    exit 0
}

$server = Read-ServerConstants -ServerPy $script:ServerPy
$firmwarePath = Join-Path (Join-Path $script:OtaDir "firmware") $server.FirmwareName
$targetVersion = Get-VersionFromFirmwareName -Name $server.FirmwareName
if (-not $targetVersion) {
    Write-Bad "The update server's firmware file name is not in the expected aloha-<build>.zip form: $($server.FirmwareName)"
    exit 1
}
if (-not (Test-Path -LiteralPath $firmwarePath -PathType Leaf)) {
    Write-Bad "The firmware file is missing, so nothing has been done to the Portal."
    foreach ($line in (Get-FirmwareHelpLines -Path $firmwarePath -Name $server.FirmwareName)) { Write-Host $line }
    exit 1
}

try {
    Write-Host "Firmware:      $firmwarePath"
    Write-Host "Target build:  $targetVersion"

    Bootstrap-Deps -Needs @("python")

    Write-Phase "Finding the Portal"
    Resolve-Serial
    Write-Host "Device serial: $($script:Serial)"
    if (-not (Wait-PortalReady -TimeoutSeconds 120)) {
        Write-AdbRecoveryHint -NextRun $script:AdbHintNextRun
        throw "The Portal is not ready (ADB not connected, or still booting)."
    }
    $currentVersion = Get-PortalBuildVersion
    Write-Host "Current build: $currentVersion"
    $verdict = Get-VersionVerdict -Current $currentVersion -Target $targetVersion -Claimed $server.ClaimedVersion
    if ($verdict -eq "refuse") {
        throw ("This Portal is running build $currentVersion, which is the same as or newer than the build " +
               "this script offers as an update ($($server.ClaimedVersion)). A Portal only takes a firmware " +
               "change it believes is newer, so there is nothing this script can do for this Portal.")
    }
    if ($verdict -eq "already") {
        Write-Notice "This Portal is already running the build this script offers ($targetVersion), so there is nothing to do."
        if (-not (Read-YesNo `
                -Prompt "Do you want to run it anyway?  Type [Y] to continue or [N] to exit." `
                -Invalid "Invalid key, please type [Y] to continue or [N] to exit.")) {
            Write-Host "`nExiting at your request. Nothing was changed." -ForegroundColor Yellow
            exit 0
        }
    }

    # Which way this run moves the Portal's firmware. The team runs the script both
    # ways, so no message about the firmware may call it "older" when the Portal is
    # going the other way. "same" is the Portal already being on the build served.
    $script:FirmwareWord = if ($verdict -eq "already") { "same" } elseif ($targetVersion -lt $currentVersion) { "older" } else { "newer" }
    $script:FirmwareDone = if ($script:FirmwareWord -eq "newer") {
        "Done!  Your Portal is now on the newer firmware."
    } elseif ($script:FirmwareWord -eq "same") {
        "Done!  Your Portal is on build $targetVersion."
    } else {
        "Done!  Your Portal is back on the older firmware."
    }

    # The Portal's screen title. This run is an update or a revert, never a setup,
    # so the title may not say "setup".
    if ($script:FirmwareWord -eq "newer") {
        $script:SetupScreenTitle = "Updating your Portal to the newer firmware"
    } elseif ($script:FirmwareWord -eq "same") {
        $script:SetupScreenTitle = "Putting the same firmware on your Portal"
    } else {
        $script:SetupScreenTitle = "Putting your Portal back on the older firmware"
    }

    # The Portal's checklist: one group per phase of this run, in the order the run
    # performs them. A phase shows one item of its own, or the item named here with
    # its steps as children.
    $script:OtaPhaseCatalogue = @(
        @{ n = 1; label = "Finding the Portal" }
        @{ n = 2; label = "Finding this PC's address on the Portal's network" }
        @{ n = 3; label = "Starting the update server" }
        @{ n = 4; label = "Giving the Portal a way back in" }
        @{ n = 5; label = "Pointing the Portal at this PC" }
        @{ n = 6; label = "Preparing the Portal for the $script:FirmwareWord firmware" }
        @{ n = 7; label = "Waiting for the Portal to download and apply the $script:FirmwareWord firmware" }
    )
    $screenText = @{
        1 = @{ Text = "Finding the Portal"; Detail = "Reading the Portal's build number." }
        2 = @{ Text = "Finding this PC's address"; Detail = "This step is quick." }
        3 = @{ Text = "Starting the update server on this PC"; Detail = "The server reads the firmware file first, which can take a moment." }
        4 = @{ Text = "Giving the Portal a way back in"; Detail = "The Portal may restart while this runs." }
        5 = @{ Text = "Pointing the Portal at this PC"; Detail = "If the Portal asks to allow a VPN connection, tap Allow." }
        6 = @{ Item = "Getting root access"; Steps = (New-ExploitChecklistSteps -CleanBootOnly) }
        7 = @{ Item = "Downloading and installing the firmware"; Steps = @(
            @{ Key = "download"; Text = "Download the firmware"; Detail = "Usually 10 to 20 minutes, but it can take longer on slow connections." }
            @{ Key = "install";  Text = "Install it";            Detail = $script:OtaWaitDetail }
            @{ Key = "finish";   Text = "Finish the install";    Detail = "The Portal restarts onto the $script:FirmwareWord build to finish." }
        ) }
    }
    $wanted = @{}
    foreach ($ph in $script:OtaPhaseCatalogue) { $wanted[$ph.n] = $true }
    $script:SetupScreenSteps = New-SetupScreenSteps -Catalogue $script:OtaPhaseCatalogue -Wanted $wanted -ScreenText $screenText
    # The detail each step of the wait starts with, so the wait loop can put the live
    # progress after it rather than in place of it.
    $script:OtaStepDetail = @{}
    foreach ($sub in $screenText[7].Steps) { $script:OtaStepDetail[$sub.Key] = $sub.Detail }
    # The first step is already finished by the time the screen goes up: it is the
    # step that found the Portal, and the screen cannot be installed before that.
    $foundStep = @($script:SetupScreenSteps | Where-Object { $_.Phase -eq 1 })[0]
    $foundStep.State = "done"
    # The app-verification state this run found. It is read before the screen goes
    # up because installing the checklist app turns verification off on a Portal
    # that still has it on; a read after that would save this run's own change.
    $verifier = Get-AppVerifierState
    $script:VerifierBefore = $verifier
    Start-SetupScreen
    Start-SetupScreenHeartbeat

    Start-OtaPhase 2
    $wlan = Get-PortalWlanAddress
    if (-not $wlan) {
        throw ("Could not read the Portal's Wi-Fi address. Connect the Portal to Wi-Fi " +
               "(Settings -> Network), then run this script again.")
    }
    Write-Host "Portal address: $($wlan.Address)"
    $pcAddress = Select-PcAddressForPortal -PortalAddress $wlan.Address -PrefixLength $wlan.PrefixLength `
        -Candidates ([string[]](Get-LocalIPv4Candidates))
    if (-not $pcAddress) {
        throw ("This PC has no address on the same network as the Portal ($($wlan.Address)). " +
               "Connect this PC to the same Wi-Fi network or router as the Portal, then run this script again.")
    }
    Write-Ok "This PC's address: $pcAddress"

    Start-OtaPhase 3
    Start-OtaServer
    if (-not (Wait-OtaServerReady -TimeoutSeconds 120)) {
        Write-Host "The update server did not start. Its output is in:" -ForegroundColor Red
        Write-Host "    $script:ServerOutLog"
        Write-Host "    $script:ServerErrLog"
        throw ("The update server did not start. Check that port 443 is free and that the firmware file " +
               "is a complete download, then run this script again.")
    }
    Write-Ok "The update server is running."

    Start-OtaPhase 4
    if (Test-RecoveryChannel) {
        Write-Ok "The Portal already has its wireless recovery channel."
    } else {
        Write-Notice "Setting up the wireless recovery channel (this keeps working across restarts)."
        Assert-BuildOutputs
        $adbLogDir = Join-Path $script:LogDir "persistent-adb"
        New-Item -ItemType Directory -Force -Path $adbLogDir | Out-Null
        $pyArgs = @($script:Provisioner, "--serial", $script:Serial, "--persistent-wireless-adb",
                "--attempts", 3, "--log-dir", $adbLogDir, "--skip-build")
        # This run restarts the Portal too: the provisioner counts it down and puts
        # the checklist back after each restart; the five root-work steps stay with
        # the phase that does the exploit.
        if ($script:SetupScreenLive) { $pyArgs += @("--screen-package", $script:SetupScreenPackage) }
        $r = Invoke-Provisioner -PyArgs $pyArgs -LogDir $adbLogDir
        if ($r.Code -ne 0) {
            Write-AdbRecoveryHint -NextRun $script:AdbHintNextRun
            throw "The wireless recovery step failed: $($r.Error)  (exit $($r.Code); full output in $adbLogDir\provisioner.log)"
        }
        $script:PortalIp = $null
        if (-not (Wait-PortalReady -TimeoutSeconds 180)) {
            Write-AdbRecoveryHint -NextRun $script:AdbHintNextRun
            throw "The Portal did not come back after the wireless recovery step."
        }
        if (-not (Wait-RecoveryChannel -TimeoutSeconds 180)) {
            Write-AdbRecoveryHint -NextRun $script:AdbHintNextRun
            throw ("The wireless recovery channel is not working. Make sure the Portal is connected to Wi-Fi " +
                   "(the wireless channel needs a Wi-Fi address), then run this script again.")
        }
        Write-Ok "The wireless recovery channel is ready."
    }

    Start-OtaPhase 5
    $guardApk = Join-Path $script:ToolRoot "dns-guard\build\portal-dnsguard.apk"
    if (-not (Test-Path -LiteralPath $guardApk)) {
        throw ("Missing the DNS guard app: $guardApk  (build it with the dns-guard Makefile on a Linux " +
               "build host, or restore it from the release bundle.)")
    }

    $dnsMode = Get-PortalSetting -Namespace "global" -Name "private_dns_mode"
    $dnsSpecifier = Get-PortalSetting -Namespace "global" -Name "private_dns_specifier"
    $vpnApp = Get-PortalSetting -Namespace "secure" -Name "always_on_vpn_app"
    if ($vpnApp -eq "null") { $vpnApp = "" }
    # The guard APK is not signed by Facebook, so the install below turns app
    # verification off. The state saved is the one read at the start of the run,
    # before the checklist app could change it.
    # A snapshot that was saved but not put back is never overwritten: after a
    # hard stop the settings on the Portal are this script's own, not the user's.
    $saved = Read-SessionState
    if (-not $saved -or $saved.restored) {
        Save-SessionState -Mode $dnsMode -Specifier $dnsSpecifier -AlwaysOnVpn $vpnApp -Verifier $verifier
    } else {
        Write-Notice "Keeping the settings an earlier run saved (it was stopped before it put them back)."
        $script:SessionStateFromEarlierRun = $true
    }
    $script:SessionStateInUse = $true
    $script:AlwaysOnVpnBefore = $vpnApp

    Disable-AppVerifier
    Install-Apk $guardApk $script:GuardPackage

    if ($dnsMode -ne "off") {
        $dnsModeWas = if (-not $dnsMode -or $dnsMode -eq "null") { "not set" } else { "'$dnsMode'" }
        Write-Host "Turning Private DNS off (it was $dnsModeWas) so the Portal asks the guard."
        $script:DnsModeBefore = $dnsMode
        $script:DnsSet = $true
        Invoke-Adb shell settings put global private_dns_mode off | Out-Null
    }

    Write-Notice "Starting the DNS guard, pointed at this PC."
    $script:GuardStarted = $true
    if (-not (Start-GuardRedirect -Target $pcAddress -TimeoutSeconds 120)) {
        throw ("The DNS guard did not come up within 120 seconds (no process, or no VPN tunnel). " +
               "Run this script again; if the Portal asks whether to let the guard connect, tap Allow on it.")
    }
    # Leave the guard's status screen (the service keeps running) and put the
    # checklist back in front, where it stays while the waits run.
    $null = Invoke-AdbQuiet shell input keyevent KEYCODE_HOME
    Update-SetupScreen

    if (-not (Wait-RedirectToPc -Target $pcAddress -TimeoutSeconds 60)) {
        throw ("The Portal is not asking this PC about the update names yet, so the firmware could not be " +
               "downloaded. Run this script again; if the Portal is showing a 'Connection request' dialog, " +
               "tap Allow on it.")
    }
    Write-Ok "The Portal is asking this PC about the update names."

    # The update preparation reboots the Portal, and the guard has to be back in
    # redirect mode by the time the Portal asks for the update. The always-on VPN
    # setting is what makes Android start the guard again on its own at boot.
    Write-Notice "Making the guard the Portal's always-on VPN, so it comes back after a reboot."
    Invoke-Adb shell settings put secure always_on_vpn_app $script:GuardPackage | Out-Null
    $script:AlwaysOnVpnSet = $true
    if ((Invoke-AdbQuiet shell settings get secure always_on_vpn_app).Output -ne $script:GuardPackage) {
        throw ("The Portal did not take the always-on VPN setting, so the guard would not come back after the " +
               "reboot this update needs. Run this script again, and tell the Portal to allow the guard's VPN " +
               "connection if it asks.")
    }

    Start-OtaPhase 6
    Write-Notice "This uses the exploit on the Portal. Keep the USB cable connected and leave the Portal alone."
    Assert-BuildOutputs
    $otaLogDir = Join-Path $script:LogDir "ota-prep"
    New-Item -ItemType Directory -Force -Path $otaLogDir | Out-Null
    $pyArgs = @($script:Provisioner, "--serial", $script:Serial, "--ota-prep",
            "--attempts", 3, "--log-dir", $otaLogDir, "--skip-build")
    # This phase does the root work, so the provisioner ticks its five steps on the
    # Portal's checklist as well as counting the Portal down before each restart.
    if ($script:SetupScreenLive) { $pyArgs += @("--screen-package", $script:SetupScreenPackage, "--screen-steps") }
    $r = Invoke-Provisioner -PyArgs $pyArgs -LogDir $otaLogDir
    $otaLog = Join-Path $otaLogDir "provisioner.log"
    $otaText = if (Test-Path -LiteralPath $otaLog) { Get-Content -LiteralPath $otaLog -Raw } else { "" }
    if ($otaText -match 'COREPATTERN_OTA_PREP_KEEP_ARMED') {
        Write-Host ("The exploit on the Portal stays armed until the update restarts it, which is expected, " +
                    "and it clears itself on that restart.") -ForegroundColor Yellow
    }
    if ($r.Code -ne 0 -or $otaText -notmatch 'OTA_PREP_INSTALLED') {
        Write-AdbRecoveryHint -NextRun $script:AdbHintNextRun
        throw "The Portal was not prepared for the update: $($r.Error)  (exit $($r.Code); full output in $otaLog)"
    }
    Write-Ok "The Portal is ready for the update."

    # The preparation reboots the Portal, so this is where the redirect has to
    # have come back. Without it the Portal asks Meta for the update instead.
    if (-not (Wait-RedirectToPc -Target $pcAddress -TimeoutSeconds 60)) {
        throw ("The Portal is not asking this PC about the update names any more, so the update it looked for " +
               "may have come from Meta. Restart the Portal, then run this script again; if it happens again, " +
               "tell the Portal to allow the guard's VPN connection.")
    }
    Write-Ok "The Portal is still asking this PC about the update names."

    Start-OtaPhase 7
    Write-Host "This usually takes 10 to 20 minutes. Do not unplug the USB cable or turn the Portal off."
    $firmwareBytes = (Get-Item -LiteralPath $firmwarePath).Length
    $progress = Watch-OtaProgress -FirmwareBytes $firmwareBytes -TimeoutSeconds 1800

    if ($progress.Rebooted) {
        $after = Get-PortalBuildVersion
        if ($after -eq $targetVersion) {
            Write-Host "The Portal restarted by itself and is now on build $after." -ForegroundColor Green
            Set-SetupScreenStep -Phase 7 -Key "finish" -State "done"
            $script:Reverted = $true
            Complete-OtaScreen
            Write-DoneBox $script:FirmwareDone
        } else {
            $reason = ("The Portal restarted but is still on build $after, so the " +
                       "$script:FirmwareWord firmware was not put in place.")
            Write-Bad $reason
            $script:ScreenFailure = $reason
            Write-Host "Run this script again; it starts from the beginning and does no harm."
            $script:ExitCode = 1
        }
    } elseif ($progress.Ready) {
        Write-Ok "The Portal has the $script:FirmwareWord firmware ready and only needs its restart."
        if (Read-YesNo `
                -Prompt "Restart the Portal now to finish?  Type [Y] to restart it now or [N] to restart it yourself later." `
                -Invalid "Invalid key, please type [Y] to restart it now or [N] to restart it yourself later.") {
            Write-Notice "Restarting the Portal."
            $outcome = Restart-Portal
            if ($outcome -eq "back") {
                throw ("The Portal answered again without restarting, so the $script:FirmwareWord firmware is " +
                       "not installed yet. Restart the Portal by hand (hold the power button, or unplug it and " +
                       "plug it back in); the install finishes on that restart. You do not need to run this " +
                       "script again.")
            }
            if ($outcome -ne "restarted") {
                Write-AdbRecoveryHint -NextRun $script:AdbHintNextRun
                throw "The Portal did not come back after the restart."
            }
            if (-not (Wait-PortalReady -TimeoutSeconds 180)) {
                Write-AdbRecoveryHint -NextRun $script:AdbHintNextRun
                throw "The Portal did not finish starting up after the restart."
            }
            $after = Get-PortalBuildVersion
            if ($after -ne $targetVersion) {
                throw "The Portal came back on build $after, not $targetVersion."
            }
            Write-Host "The Portal is on build $after." -ForegroundColor Green
            Set-SetupScreenStep -Phase 7 -Key "finish" -State "done"
            $script:Reverted = $true
            Complete-OtaScreen
            Write-DoneBox $script:FirmwareDone
        } else {
            Write-Ok "The Portal will finish the job the next time it is restarted."
            Write-Host "To finish: restart the Portal (hold the power button, or unplug it and plug it back in)."
            Write-Host "You do not need to run this script again."
            Set-SetupScreenStep -Phase 7 -Key "finish" -State "skipped"
            Complete-OtaScreen
        }
    } else {
        $reason = "The Portal has not reported that the update is ready yet."
        Write-Bad $reason
        $script:ScreenFailure = $reason
        Write-Host "The download needs this script's update server and its redirect to this PC, and this run"
        Write-Host "turns both of them off as it finishes, so the Portal cannot carry on by itself."
        Write-Host "Make sure the Portal is switched on and connected to Wi-Fi, then run this script again;"
        Write-Host "it starts the download over from the beginning."
        Write-Host "If the download never starts at all, check that Windows Firewall allows Python to listen"
        Write-Host "on this PC (the first run asks about it; the readme has the details)."
        Write-Host "Everything this run did is in: $script:LogDir"
        $script:ExitCode = 1
    }
}
catch {
    Write-Bad $_.Exception.Message
    Write-RunError $_.Exception.Message
    $script:ScreenFailure = $_.Exception.Message
    Write-Host "PORTAL_REVERT_FAILED" -ForegroundColor Red
    $script:ExitCode = 1
}
finally {
    Invoke-Cleanup
    # The Portal's screen is settled last, after the cleanup has had its say, so the
    # step that failed and its reason are what the Portal is left showing. This runs
    # on a Ctrl+C stop too, where the run ends without a reason of its own.
    if ($script:ScreenFailure) {
        Show-SetupScreenFailure -ErrorText $script:ScreenFailure
    } elseif (-not $script:ScreenSettled) {
        Show-SetupScreenFailure -ErrorText "The run was stopped before it finished."
    }
    # The beat goes last on purpose: the cleanup above can wait a minute for the DNS
    # guard's tunnel, and the screen gives up after fifteen seconds without a word.
    Stop-SetupScreenHeartbeat
}

if ($script:Reverted) {
    Write-Host "PORTAL_REVERT_OK build=$targetVersion" -ForegroundColor Green
}
exit $script:ExitCode
