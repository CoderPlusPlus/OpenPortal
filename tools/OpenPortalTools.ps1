# Helpers shared by the launcher scripts; the caller sets these script-scope variables: Serial, PythonExe, DepsDir, PortalIp, LogDir, LogRoot, ToolRoot, SdkRoot.
# ToolRoot has to be set before this file is dot-sourced: the setup screen's APK path is built from it here.

function Write-Phase([string]$m) { Write-Host "`n== $m" -ForegroundColor Cyan }
function Write-Ok([string]$m)    { Write-Host "[ok]  $m" -ForegroundColor Green }
function Write-Notice([string]$m){ Write-Host "[..]  $m" -ForegroundColor Yellow }
function Write-Bad([string]$m)   { Write-Host "[!!]  $m" -ForegroundColor Red }

# A padded ASCII box for the final message.
function Write-DoneBox([string]$Text, [int]$Width = 64) {
    if ($Text.Length -gt $Width - 2) { $Width = $Text.Length + 2 }
    $border = "+" + ("-" * $Width) + "+"
    $blank  = "|" + (" " * $Width) + "|"
    $pad    = $Width - $Text.Length
    $left   = [math]::Floor($pad / 2)
    $right  = $pad - $left
    $mid    = "|" + (" " * $left) + $Text + (" " * $right) + "|"
    Write-Host ""
    Write-Host $border -ForegroundColor Green
    Write-Host $blank  -ForegroundColor Green
    Write-Host $mid    -ForegroundColor Green
    Write-Host $blank  -ForegroundColor Green
    Write-Host $border -ForegroundColor Green
    Write-Host ""
}

# A padded ASCII box around several lines, for a block of instructions. The box is as
# wide as its longest line plus its margin on each side.
function Write-InfoBox {
    param([string[]]$Lines, [int]$Margin = 2)
    $width = 0
    foreach ($line in $Lines) { if ($line.Length -gt $width) { $width = $line.Length } }
    $width += $Margin * 2
    $border = "+" + ("-" * $width) + "+"
    Write-Host ""
    Write-Host $border -ForegroundColor Green
    foreach ($line in $Lines) {
        $pad = " " * ($width - $Margin - $line.Length)
        Write-Host ("|" + (" " * $Margin) + $line + $pad + "|") -ForegroundColor Green
    }
    Write-Host $border -ForegroundColor Green
    Write-Host ""
}

# Prompt for a single Y/N keypress. Returns $true for Y and $false for N; any
# other key prints $Invalid and asks again. Reads one keystroke (no Enter), or a
# line when input is redirected (so a scripted/piped run can't hang).
function Read-YesNo {
    param(
        [Parameter(Mandatory)][string]$Prompt,
        [Parameter(Mandatory)][string]$Invalid
    )
    while ($true) {
        Write-Host $Prompt -ForegroundColor Cyan
        $key = ""
        if ([Console]::IsInputRedirected) {
            $line = [Console]::In.ReadLine()
            if ($null -eq $line) { return $false }   # no more input: decline, don't hang
            $key = $line.Trim().ToUpperInvariant()
        } else {
            try {
                $key = [Console]::ReadKey($true).Key.ToString().ToUpperInvariant()
                Write-Host $key
            } catch {
                # No console (e.g. ISE or remoting): read a line instead.
                $line = Read-Host
                if (-not $line) { return $false }
                $key = $line.Trim().ToUpperInvariant()
            }
        }
        if ($key -eq "Y") { return $true }
        if ($key -eq "N") { return $false }
        Write-Host $Invalid -ForegroundColor Red
        Write-Host ""
    }
}

# Show the risk warning and require an explicit Y. Returns $true to continue.
function Confirm-RiskWarning {
    Write-Host ""
    Write-Host "USE AT YOUR OWN RISK.  I AM NOT RESPONSIBLE IF THE SCRIPT RESULTS IN A BRICKED DEVICE!" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "I've tested the script myself, but like any script that uses exploits, there's always a"
    Write-Host "small risk of a boot loop or other unrecoverable error happening.  You agree by using the"
    Write-Host "script that you have read and understand this warning."
    Write-Host ""
    return Read-YesNo `
        -Prompt "Press [Y] to acknowledge and continue or [N] to exit." `
        -Invalid "Invalid key, please choose [Y] to acknowledge the warning and continue or [N] to exit."
}

# ---------------------------------------------------------------------------
# Dependency bootstrap. For each tool we first look for one that is already
# present (on PATH, in JAVA_HOME, or in an installed Android SDK); we only
# download into <script>\deps\ when nothing usable exists.
# ---------------------------------------------------------------------------

function Download-File {
    param([string]$Url, [string]$OutFile)
    New-Item -ItemType Directory -Force -Path (Split-Path $OutFile -Parent) | Out-Null
    Write-Notice "downloading $(Split-Path $OutFile -Leaf) ..."
    $tmp = "$OutFile.download"
    $prev = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try { Invoke-WebRequest -Uri $Url -OutFile $tmp -UseBasicParsing } finally { $ProgressPreference = $prev }
    Move-Item -LiteralPath $tmp -Destination $OutFile -Force
}

# --- find-what-already-exists helpers (return a path, or $null) ---

function Get-AdbPath {
    $cmd = Get-Command adb.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $local = Join-Path $script:DepsDir "platform-tools\adb.exe"
    if (Test-Path -LiteralPath $local) { return $local }
    foreach ($root in @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT, (Join-Path $env:LOCALAPPDATA "Android\Sdk"))) {
        if ($root) {
            $p = Join-Path $root "platform-tools\adb.exe"
            if (Test-Path -LiteralPath $p) { return $p }
        }
    }
    return $null
}

function Get-JavaPath {
    $cands = @()
    if ($env:JAVA_HOME) { $cands += (Join-Path $env:JAVA_HOME "bin\java.exe") }
    $cands += @(Get-Command java.exe -All -ErrorAction SilentlyContinue | ForEach-Object { $_.Source })
    $cands += @(Get-ChildItem "C:\Program Files\*\bin\java.exe" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $cands += @(Get-ChildItem "C:\Program Files (x86)\*\bin\java.exe" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $cands += (Join-Path $script:DepsDir "jre\bin\java.exe")
    return ($cands | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1)
}

function Get-ApksigJar {
    $local = Join-Path $script:DepsDir "apksig.jar"
    if (Test-Path -LiteralPath $local) { return $local }
    # An installed Android SDK's apksigner.jar works just as well.
    $roots = @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT, (Join-Path $env:LOCALAPPDATA "Android\Sdk"), $SdkRoot) |
        Where-Object { $_ }
    foreach ($root in $roots) {
        $bt = Join-Path $root "build-tools"
        if (-not (Test-Path -LiteralPath $bt)) { continue }
        $hit = Get-ChildItem $bt -Directory -ErrorAction SilentlyContinue |
            Sort-Object { try { [version]($_.Name -replace '[^0-9.].*$', '') } catch { [version]'0.0' } } -Descending |
            ForEach-Object { Join-Path $_.FullName "lib\apksigner.jar" } |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if ($hit) { return $hit }
    }
    return $null
}

# --- ensure-available: use what exists, download only what is missing ---

function Ensure-Adb {
    $adb = Get-AdbPath
    if ($adb) {
        Write-Host "adb:    $adb"
        $env:PATH = "$(Split-Path $adb -Parent);$env:PATH"
        return
    }
    Write-Notice "adb not found; fetching Android platform-tools ..."
    $zip = Join-Path $script:DepsDir "platform-tools.zip"
    Download-File "https://dl.google.com/android/repository/platform-tools-latest-windows.zip" $zip
    Expand-Archive -LiteralPath $zip -DestinationPath $script:DepsDir -Force
    Remove-Item -LiteralPath $zip -Force
    $dir = Join-Path $script:DepsDir "platform-tools"
    if (-not (Test-Path -LiteralPath (Join-Path $dir "adb.exe"))) { throw "Could not obtain adb (platform-tools download failed)." }
    Write-Host "adb:    $(Join-Path $dir 'adb.exe')  (downloaded)"
    $env:PATH = "$dir;$env:PATH"
}

function Ensure-Java {
    $java = Get-JavaPath
    if ($java) {
        Write-Host "Java:   $java"
        $env:PATH = "$(Split-Path $java -Parent);$env:PATH"
        return
    }
    Write-Notice "Java not found; fetching a JRE ..."
    $zip = Join-Path $script:DepsDir "jre.zip"
    Download-File "https://api.adoptium.net/v3/binary/latest/21/ga/windows/x64/jre/hotspot/normal/eclipse" $zip
    $tmp = Join-Path $script:DepsDir "jre-extract"
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    Expand-Archive -LiteralPath $zip -DestinationPath $tmp -Force
    Remove-Item -LiteralPath $zip -Force
    $inner = Get-ChildItem $tmp -Directory | Select-Object -First 1
    $dir = Join-Path $script:DepsDir "jre"
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
    if ($inner) { Move-Item -LiteralPath $inner.FullName -Destination $dir -Force }
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath (Join-Path $dir "bin\java.exe"))) { throw "Could not obtain Java (JRE download failed)." }
    Write-Host "Java:   $(Join-Path $dir 'bin\java.exe')  (downloaded)"
    $env:PATH = "$dir\bin;$env:PATH"
}

function Ensure-Apksig {
    $jar = Get-ApksigJar
    if ($jar) { Write-Host "apksig: $jar"; return $jar }
    Write-Notice "apksig not found; fetching it ..."
    $jar = Join-Path $script:DepsDir "apksig.jar"
    Download-File "https://dl.google.com/dl/android/maven2/com/android/tools/build/apksig/8.7.3/apksig-8.7.3.jar" $jar
    Write-Host "apksig: $jar  (downloaded)"
    return $jar
}

# A Python runtime (the provisioner is a Python program; Windows has no built-in).
function Get-PythonPath {
    $cands = @()
    $cands += @(Get-Command python.exe -All -ErrorAction SilentlyContinue | ForEach-Object { $_.Source })
    $cands += @(Get-Command python3.exe -All -ErrorAction SilentlyContinue | ForEach-Object { $_.Source })
    $cands += (Join-Path $script:DepsDir "python\python.exe")
    foreach ($c in $cands) {
        if (-not $c) { continue }
        if ($c -match '\\WindowsApps\\') { continue }   # Microsoft Store alias stub (0-byte)
        if (-not (Test-Path -LiteralPath $c)) { continue }
        try { if ((Get-Item -LiteralPath $c).Length -le 0) { continue } } catch { continue }
        return $c
    }
    return $null
}

function Ensure-Python {
    $dir = Join-Path $script:DepsDir "python"
    $py = Get-PythonPath
    if (-not $py) {
        Write-Notice "Python not found; fetching a portable Python ..."
        $zip = Join-Path $script:DepsDir "python.zip"
        Download-File "https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip" $zip
        Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
        Expand-Archive -LiteralPath $zip -DestinationPath $dir -Force
        Remove-Item -LiteralPath $zip -Force
        $py = Join-Path $dir "python.exe"
        if (-not (Test-Path -LiteralPath $py)) { throw "Could not obtain Python." }
        Write-Host "Python: $py  (downloaded)"
    } else {
        Write-Host "Python: $py"
    }
    # The embeddable build pins sys.path via a python*._pth file, so the
    # provisioner's sibling imports (meta_debloat_components, portal_targets)
    # would not resolve. Add its folder to the ._pth (system Pythons don't
    # have this file, so this is a no-op for them).
    if ((Split-Path $py -Parent) -eq $dir) {
        $pth = Get-ChildItem $dir -Filter "python*._pth" -File -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($pth) {
            $toolsDir = Join-Path $ToolRoot "tools"
            $content = [IO.File]::ReadAllText($pth.FullName)
            if ($content -notmatch [regex]::Escape($toolsDir)) {
                [IO.File]::AppendAllText($pth.FullName, "`r`n$toolsDir`r`n")
            }
        }
    }
    return $py
}

function Get-AndroidSdkRoot {
    # An explicit -SdkRoot wins, then the environment, then the user's home
    # folders, then the Windows default. The provisioner also reads the
    # environment and home folders, but not -SdkRoot or %LOCALAPPDATA%. The child
    # names use forward slashes so the home folders also resolve on Linux.
    $roots = @($SdkRoot, $env:ANDROID_SDK_ROOT, $env:ANDROID_HOME)
    $homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } elseif ($env:HOME) { $env:HOME } else { $null }
    if ($homeDir) {
        $roots += @(
            (Join-Path $homeDir "Android/Sdk"),
            (Join-Path $homeDir "Android/sdk"),
            (Join-Path $homeDir "android-sdk")
        )
    }
    if ($env:LOCALAPPDATA) { $roots += (Join-Path $env:LOCALAPPDATA "Android/Sdk") }
    foreach ($root in $roots) {
        if ($root -and (Test-Path -LiteralPath $root)) { return $root }
    }
    return $null
}

function Test-AnyFile {
    param([string]$Directory, [string[]]$Names)
    foreach ($name in $Names) {
        $path = Join-Path $Directory $name
        if (Test-Path -LiteralPath $path) { return $path }
    }
    return $null
}

function Format-CheckLine {
    param([bool]$Found, [string]$Label, [string]$Path)
    $mark = if ($Found) { "[x]" } else { "[ ]" }
    if ($Found -and $Path) { return ("  {0} {1}    {2}" -f $mark, $Label, $Path) }
    return ("  {0} {1}" -f $mark, $Label)
}

# adb is always needed. The other tools are fetched only when a selected phase
# uses them, so a Google-stack or Play-Store run does not depend on downloads it
# never touches.
function Bootstrap-Deps {
    param([string[]]$Needs = @("java", "python", "apksig"))
    Write-Phase "Checking tools"
    Ensure-Adb
    if ($Needs -contains "java") { Ensure-Java }
    if ($Needs -contains "python") { $script:PythonExe = Ensure-Python }
    if ($Needs -contains "apksig") { $null = Ensure-Apksig }
    Write-Ok "tools ready"
}

function Get-DeviceArgs {
    if ($script:Serial) { return @("-s", $script:Serial) }
    return @()
}

# Run adb with the selected device. Throws on non-zero exit. Native stderr (e.g.
# adb pull's progress line) is tolerated: with $ErrorActionPreference=Stop it
# would otherwise surface as a terminating NativeCommandError even on success.
function Invoke-Adb {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $all = @()
    $all += Get-DeviceArgs
    $all += $AdbArgs
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = @(& adb @all 2>&1 | ForEach-Object { "$_" })
    } finally {
        $ErrorActionPreference = $prev
    }
    $code = $LASTEXITCODE
    $text = ($out -join [Environment]::NewLine)
    if ($code -ne 0) {
        throw "adb $($AdbArgs -join ' ') failed ($code): $text"
    }
    return $text.Trim()
}

# Run adb, returning output + exit code without throwing.
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $all = @()
    $all += Get-DeviceArgs
    $all += $AdbArgs
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = @(& adb @all 2>&1 | ForEach-Object { "$_" })
    } finally {
        $ErrorActionPreference = $prev
    }
    return [pscustomobject]@{ Output = (($out -join [Environment]::NewLine).Trim()); Code = $LASTEXITCODE }
}

# Pick the USB serial if -Serial was not given.
function Resolve-Serial {
    if ($script:Serial) {
        $state = (Invoke-AdbQuiet get-state).Output
        if ($state -ne "device") {
            throw "Serial '$($script:Serial)' is not ready (state: '$state'). Enable USB debugging and replug."
        }
        return
    }
    $devices = @()
    foreach ($line in ((Invoke-AdbQuiet devices).Output -split "`r?`n")) {
        if ($line -match "^(\S+)\s+device\b") { $devices += $Matches[1] }
    }
    $usb = $devices | Where-Object { $_ -notmatch ":" } | Select-Object -First 1
    if (-not $usb) { $usb = $devices | Select-Object -First 1 }
    if (-not $usb) {
        throw "No adb device. Enable Developer options + USB debugging, replug, and accept the prompt on the Portal."
    }
    $script:Serial = $usb
}

function Get-PortalIp {
    if ($script:PortalIp) { return $script:PortalIp }
    $out = (Invoke-AdbQuiet shell "ip -4 addr show wlan0").Output
    if ($out -match "inet (\d+\.\d+\.\d+\.\d+)") {
        $script:PortalIp = $Matches[1]
        return $script:PortalIp
    }
    return $null
}

# True when persist.adb.tcp.port=5555 AND a shell works over adb connect.
function Test-RecoveryChannel {
    $prop = (Invoke-AdbQuiet shell getprop persist.adb.tcp.port).Output
    if ($prop -ne "5555") { return $false }
    $ip = Get-PortalIp
    if (-not $ip) { return $false }
    # adb writes to stderr when the TCP device is offline; under
    # $ErrorActionPreference=Stop that would throw and defeat the retry loop.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & adb connect "${ip}:5555" 2>&1 | Out-Null
        $id = (& adb -s "${ip}:5555" shell id 2>&1 | Out-String)
    } finally { $ErrorActionPreference = $prev }
    return ($id -match "uid=2000")
}

# Like Test-RecoveryChannel but tolerant of the channel still coming up: after a
# reboot (or a factory reset) wlan0/adbd-5555 can take a little while, so retry.
function Wait-RecoveryChannel {
    param([int]$TimeoutSeconds = 120)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($true) {
        if (Test-RecoveryChannel) { return $true }
        if ((Get-Date) -ge $deadline) { return $false }
        $script:PortalIp = $null   # re-read the IP each time (it may appear late)
        Start-Sleep -Seconds 5
    }
}

# True if the file begins with the ZIP/APK magic "PK" (browsers sometimes save
# APKs without an extension, and download pages save HTML instead).
function Test-IsZip([string]$Path) {
    try {
        $fs = [IO.File]::OpenRead($Path)
        try {
            $b = New-Object byte[] 2
            if ($fs.Read($b, 0, 2) -lt 2) { return $false }
        } finally { $fs.Close() }
        return ($b[0] -eq 0x50 -and $b[1] -eq 0x4B)
    } catch { return $false }
}

# Newest file matching a wildcard in a directory (by LastWriteTime), or $null.
# A .apk filter also matches an APK saved without an extension (browsers drop it);
# other filters require their exact extension. Only real zip/APK files count.
function Get-NewestFile {
    param([string]$Directory, [string]$Filter)
    if (-not $Directory -or -not (Test-Path -LiteralPath $Directory)) { return $null }
    $isApkFilter = $Filter -match '\.apk$'
    $base = $Filter -replace '\.(apk|apkm|xapk)$', ''
    $hit = Get-ChildItem -LiteralPath $Directory -File -ErrorAction SilentlyContinue |
        Where-Object {
            $n = $_.Name
            $match = $n -like $Filter
            if (-not $match -and $isApkFilter) {
                $match = ($n -like $base) -and ($n -notmatch '\.(apk|apkm|xapk)$')
            }
            $match -and (Test-IsZip $_.FullName)
        } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($hit) { return $hit.FullName }
    return $null
}

function Test-PackageInstalled {
    param([string]$Package)
    $out = (Invoke-AdbQuiet shell pm list packages $Package).Output
    # Match the whole line: "pm list packages <x>" filters by substring, so
    # com.google.android.gsf would otherwise also match com.google.android.gsf.login.
    foreach ($line in ($out -split "`r?`n")) {
        if ($line.Trim() -eq "package:$Package") { return $true }
    }
    return $false
}

# True when the installed version name is the same as, or newer than, the wanted one.
# A name that cannot be read as a version counts as not older, so an unreadable pair
# never becomes a reason to replace a package that is already there.
function Test-VersionAtLeast {
    param([string]$Have, [string]$Want)
    try {
        return ([version]$Have) -ge ([version]$Want)
    } catch {
        return $true
    }
}

# Install a single APK (upgrade in place), then confirm the package exists.
function Install-Apk {
    param([string]$Path, [string]$Package)
    if (-not (Test-Path -LiteralPath $Path)) { throw "Missing APK for ${Package}: $Path" }
    Write-Host "install $Package  <- $(Split-Path $Path -Leaf)"
    Invoke-Adb install -r $Path | Write-Host
    if (-not (Test-PackageInstalled $Package)) {
        throw "Install reported success but $Package is not present"
    }
}

# Whether Meta's app verifier package (com.facebook.appverifier) is on the Portal
# and whether it is already disabled. A failed read is an error, not an answer:
# one taken as "not there" would leave the verifier running and say nothing about
# it, and one taken as "not disabled" could be recorded as the state a later run
# puts back.
function Get-AppVerifierPackageState {
    $listed = Invoke-AdbQuiet shell "pm list packages -u com.facebook.appverifier"
    if ($listed.Code -ne 0) {
        throw "Could not read whether Meta's app verifier package is there (adb said: $($listed.Output))."
    }
    $present = $false
    foreach ($line in ("$($listed.Output)" -split "`r?`n")) {
        if ($line.Trim() -eq "package:com.facebook.appverifier") { $present = $true }
    }
    $disabled = $false
    if ($present) {
        $disabledList = Invoke-AdbQuiet shell "pm list packages -d -u"
        if ($disabledList.Code -ne 0) {
            throw "Could not read whether Meta's app verifier package is disabled (adb said: $($disabledList.Output))."
        }
        foreach ($line in ("$($disabledList.Output)" -split "`r?`n")) {
            if ($line.Trim() -eq "package:com.facebook.appverifier") { $disabled = $true }
        }
    }
    return [pscustomobject]@{ Present = $present; Disabled = $disabled }
}

# Meta's FacebookAppVerifier rejects every app not signed by Facebook. Disable it
# so installs go through: the framework verifier setting, adb-install
# verification, and Meta's own verifier package (com.facebook.appverifier), which
# gates app-initiated Play Store installs. Harmless to re-run.
function Disable-AppVerifier {
    $cur = (Invoke-AdbQuiet shell settings get global package_verifier_enable).Output
    if ($cur -ne "0") {
        Write-Host "disabling package verifier (was $cur)"
        Invoke-Adb shell settings put global package_verifier_enable 0 | Out-Null
    }
    $adbcur = (Invoke-AdbQuiet shell settings get global verifier_verify_adb_installs).Output
    if ($adbcur -ne "0") {
        Write-Host "disabling adb-install verification (was $adbcur)"
        Invoke-Adb shell settings put global verifier_verify_adb_installs 0 | Out-Null
    }
    # A Portal without the verifier package is left alone: only a package that is
    # really there is disabled, so adb is never asked to disable something absent.
    $package = Get-AppVerifierPackageState
    if (-not $package.Present) { return }
    if (-not $package.Disabled) {
        Write-Host "disabling Meta's app verifier (com.facebook.appverifier)"
        Invoke-Adb shell pm disable-user --user 0 com.facebook.appverifier | Out-Null
    }
}

# Play Services is a sideloaded app here, not a system app, so Android's background
# limits apply to it and it stops itself when it cannot start a background service --
# which makes the apps that use it fail. A package on the battery-optimization
# whitelist is exempt from those limits, which is what keeps it running.
function Test-BatteryExemption {
    param([string]$Package)
    $out = (Invoke-AdbQuiet shell "dumpsys deviceidle whitelist").Output
    foreach ($line in ($out -split "`r?`n")) {
        $fields = $line.Trim() -split ','
        if ($fields.Count -ge 2 -and $fields[0] -like "user*" -and $fields[1] -eq $Package) { return $true }
    }
    return $false
}

# Puts a package on the battery-optimization whitelist and confirms it took.
# Harmless to re-run: an already-exempt package is left as it is.
function Enable-BatteryExemption {
    param([string]$Package)
    if (Test-BatteryExemption $Package) {
        Write-Host "$Package is already exempt from battery optimization; skipping"
        return
    }
    Write-Host "exempting $Package from battery optimization"
    Invoke-Adb shell "dumpsys deviceidle whitelist +$Package" | Out-Null
    if (-not (Test-BatteryExemption $Package)) {
        throw "could not exempt $Package from battery optimization"
    }
}

# What to do when the Portal is not reachable over ADB. The Portal does not keep
# ADB on across reboots (Meta's ADB switch turns itself off at boot), so this is
# common while the exploit is rebooting the device. $NextRun is the last line, so
# each caller names its own way back in: not every caller resumes where it left off.
function Write-AdbRecoveryHint {
    param([string]$NextRun = "Then re-run OpenPortal; it resumes where it left off.")
    Write-Host ""
    Write-Notice "The Portal is not reachable over ADB. The Portal does not keep ADB enabled"
    Write-Notice "across reboots, so after each reboot you may need to:"
    Write-Notice "  1. On the Portal: Settings -> Debug -> ADB Enabled (turn it back on)."
    Write-Notice "  2. Tap Allow if an 'Allow USB debugging?' prompt appears."
    Write-Notice "  3. If it still will not reconnect, run:  adb -d tcpip 5555"
    Write-Notice $NextRun
}

# Wait until the Portal is connected AND finished booting (sys.boot_completed=1).
# Returns $true when ready, $false on timeout. A device whose adbd is up but is
# still booting would otherwise pass Resolve-Serial, then fail inside the exploit.
function Wait-PortalReady {
    param([int]$TimeoutSeconds = 120)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $toldUnauthorized = $false
    while ($true) {
        $state = (Invoke-AdbQuiet get-state).Output
        if ($state -eq "device") {
            if ((Invoke-AdbQuiet shell getprop sys.boot_completed).Output -eq "1") { return $true }
        } elseif ($state -eq "unauthorized" -and -not $toldUnauthorized) {
            Write-Notice "On the Portal's screen, tap 'Allow' on the 'Allow USB debugging?' prompt."
            $toldUnauthorized = $true
        }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Seconds 3
    }
}

# Run the provisioner, streaming its output and saving it to
# <LogDir>\provisioner.log (so the log folder is never empty). Returns its exit code.
function Invoke-Provisioner {
    param([string[]]$PyArgs, [string]$LogDir)
    $logFile = Join-Path $LogDir "provisioner.log"
    # Write UTF-8 throughout (Tee-Object would mix encodings with a pre-written header).
    $writer = New-Object System.IO.StreamWriter($logFile, $false, (New-Object System.Text.UTF8Encoding($false)))
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'   # native stderr must not become a terminating error
    $seen = New-Object System.Collections.Generic.List[string]
    try {
        $writer.WriteLine("# OpenPortal provisioner run $(Get-Date -Format o)")
        & $script:PythonExe @PyArgs 2>&1 | ForEach-Object {
            $line = "$_"
            $seen.Add($line)
            # Keep the provisioner's stderr (its banner and PROVISION_ERROR) red, as before.
            if ($_ -is [System.Management.Automation.ErrorRecord]) {
                Write-Host $line -ForegroundColor Red
            } else {
                Write-Host $line
            }
            $writer.WriteLine($line)
        }
    } finally {
        $writer.Dispose()
        $ErrorActionPreference = $prev
    }
    # The reason the provisioner prints when it stops, so a caller can show it
    # rather than only pointing at the log file.
    $reason = ($seen | Where-Object { $_ -match '^PROVISION_ERROR:' } | Select-Object -Last 1)
    if (-not $reason) { $reason = ($seen | Where-Object { $_.Trim() } | Select-Object -Last 1) }
    return [pscustomobject]@{ Code = $LASTEXITCODE; Error = "$reason" }
}

function New-LogDir {
    $dir = Join-Path $LogRoot (Get-Date -Format "yyyyMMdd-HHmmss")
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $script:LogDir = $dir
    Write-Host "Logs:          $dir"
    return $dir
}

# Append an error to the current log folder (it is already on the console). Falls
# back to a fresh folder if the failure happened before a phase made one.
function Write-RunError {
    param([string]$Message)
    try {
        if (-not $script:LogDir) { $null = New-LogDir }
        $line = "{0}  ERROR  {1}" -f (Get-Date -Format o), $Message
        Add-Content -LiteralPath (Join-Path $script:LogDir 'error.log') -Value $line
        Write-Host "See $($script:LogDir)\error.log" -ForegroundColor DarkGray
    } catch { }
}

# The prebuilt files a --skip-build run needs: the core-pattern exploit, its
# package helper and its ADB boot hook, plus the UID-1000 helper, hook and
# runtime APK that the wireless-ADB step and the older route's permission-grant
# step install. On the core-pattern route the permission-grant step runs
# portal-packages and installs none of them. The provisioner's build for that
# route only checks that they exist, so a bundle has to carry them all: one
# missing file fails mid-run.
function Assert-BuildOutputs {
    $required = @(
        (Join-Path $ToolRoot "exploit-corepattern\build\portal-exploit"),
        (Join-Path $ToolRoot "exploit-corepattern\build\portal-packages"),
        (Join-Path $ToolRoot "exploit-corepattern\build\portal-adb-boot"),
        (Join-Path $ToolRoot "exploit-corepattern\build\ota-flip"),
        (Join-Path $ToolRoot "exploit-corepattern\build\ue-flip"),
        (Join-Path $ToolRoot "uid1000-helper\build\portal-camera-led-watch-aloha"),
        (Join-Path $ToolRoot "uid1000-helper\build\portal-uid1000-hook-aloha.bin"),
        (Join-Path $ToolRoot "uid1000-helper\build\portal-uid1000-runtime.apk")
    )
    $missing = @($required | Where-Object { -not (Test-Path -LiteralPath $_) })
    if ($missing.Count -gt 0) {
        $list = ($missing | ForEach-Object { "    $_" }) -join [Environment]::NewLine
        throw ("Missing prebuilt file(s) needed by this run:`n$list`n" +
               "Build them on a Linux build host (WSL counts) with the Makefiles in " +
               "portal-root-kiosk-satellite-main: make -C portal-root-kiosk-satellite-main/exploit-corepattern all " +
               "and make -C portal-root-kiosk-satellite-main/uid1000-helper aloha, or restore them from the release bundle.")
    }
}

# --- the DNS guard on the Portal ---------------------------------------------

# The guard is up when its process is running and its VPN tunnel exists.
function Test-DnsGuardRunning {
    $out = (Invoke-AdbQuiet shell "pidof dev.portal.dnsguard").Output
    if ($out -match '^\d+(\s|$)') { return $true }
    $out = (Invoke-AdbQuiet shell "ps -A").Output
    return [bool]($out -match 'dev\.portal\.dnsguard')
}

# The shell user is denied 'ip link show <dev>' on this firmware, so the whole list is read.
function Test-DnsGuardTunnel {
    $out = (Invoke-AdbQuiet shell "ip link").Output
    return [bool]($out -match '(?m)^\d+:\s+tun0:')
}

# Tap the VPN consent dialog's OK/Allow button when it is on screen. The dialog
# belongs to the system's own VPN confirm package, so nothing else is tapped.
function Tap-VpnConsentDialog {
    $remote = "/sdcard/portal-vpn-consent.xml"
    $null = Invoke-AdbQuiet shell "uiautomator dump $remote"
    $xml = (Invoke-AdbQuiet shell "cat $remote").Output
    if (-not $xml) { return $false }
    if ($xml -notmatch 'package="com\.android\.vpndialogs"' -and
        $xml -notmatch '(?i)(connection request|monitor network traffic)') {
        return $false
    }
    foreach ($node in [regex]::Matches($xml, '<node [^>]*>')) {
        if ($node.Value -notmatch 'text="(?<label>[^"]*)"') { continue }
        if ($Matches["label"].Trim() -notmatch '(?i)^(ok|allow)$') { continue }
        if ($node.Value -notmatch 'bounds="\[(?<x1>\d+),(?<y1>\d+)\]\[(?<x2>\d+),(?<y2>\d+)\]"') { continue }
        $x = [int](([int]$Matches["x1"] + [int]$Matches["x2"]) / 2)
        $y = [int](([int]$Matches["y1"] + [int]$Matches["y2"]) / 2)
        $null = Invoke-AdbQuiet shell "input tap $x $y"
        return $true
    }
    return $false
}

# ---------------------------------------------------------------------------
# The setup screen - a live checklist on the Portal's own display
# ---------------------------------------------------------------------------
# The app renders one JSON string sent as the 'state' extra. Windows PowerShell
# 5.1 strips double quotes out of a native command's arguments, so every quote
# in the JSON is escaped as \" for the command line, and the whole value is
# wrapped in single quotes so the Portal's shell hands am one argument. Text is
# reduced to printable ASCII and apostrophes are written as \u0027, so neither
# shell can break the value.

# The checklist app the scripts put on the Portal's screen while they work. The
# title is the screen's heading; a run that does not set one gets the launcher's
# wording.
$script:SetupScreenPackage = "dev.portal.setupscreen"
$script:SetupScreenApk = Join-Path $ToolRoot "setup-screen\build\portal-setup-screen.apk"
$script:SetupScreenLive = $false
$script:SetupScreenSteps = @()
$script:SetupScreenTitle = "Setting up your Portal"

# The runspace that beats on the setup screen while a run is in progress, or $null
# when no beat is running.
$script:SetupScreenHeartbeat = $null

# The phase the run is on now, so a phase that owns several steps (the root work)
# can be finished in one go.
$script:SetupScreenPhase = 0

# The phases whose steps are already finished before the phase loop reaches them.
$script:SetupScreenSettledPhases = @{}

# One JSON string value, safe for the two shells it passes through.
function ConvertTo-ScreenJsonString {
    param([string]$Text)
    $t = if ($Text) { ($Text -replace '\s+', ' ').Trim() } else { "" }
    $t = $t.Replace('"', "'").Replace('\', '/')
    $t = [regex]::Replace($t, '[^\x20-\x7E]', '')
    $sb = New-Object System.Text.StringBuilder
    $null = $sb.Append('"')
    foreach ($ch in $t.ToCharArray()) {
        if ($ch -eq "'") { $null = $sb.Append('\u0027') } else { $null = $sb.Append($ch) }
    }
    $null = $sb.Append('"')
    return $sb.ToString()
}

# The five steps the root work shows on the Portal's checklist, under the phase's own
# item. The texts are the names the provisioner ticks by, so they have to match its
# own list exactly. The full run restarts the Portal twice more after the clean boot,
# and -CleanBootOnly drops that promise for a run that makes the clean boot only.
function New-ExploitChecklistSteps {
    param([switch]$CleanBootOnly)
    $cleanBootDetail = "The Portal restarts so the exploit begins fresh."
    if (-not $CleanBootOnly) { $cleanBootDetail = "$cleanBootDetail Two more restarts follow." }
    return @(
        [pscustomobject]@{ Key = "clean-boot"; Text = "Starting from a clean boot";               Detail = $cleanBootDetail }
        [pscustomobject]@{ Key = "wireless";   Text = "Setting up the wireless recovery channel"; Detail = "The Portal stays reachable over Wi-Fi after a restart." }
        [pscustomobject]@{ Key = "adb";        Text = "Keeping ADB alive across restarts";        Detail = "ADB stays switched on through future restarts." }
        [pscustomobject]@{ Key = "apply";      Text = "Restarting to apply the changes";          Detail = "The changes take effect on this restart." }
        [pscustomobject]@{ Key = "verify";     Text = "Restarting to check the changes stick";    Detail = "One last restart proves everything survived." }
    )
}

# The checklist the Portal's screen shows: one group per chosen phase, in catalogue
# order. A phase shows a single item of its own, or a parent item named by the table
# with its steps as children; a named step carries a key, which is how the phase that
# owns it ticks it without naming the wording twice.
function New-SetupScreenSteps {
    param($Catalogue, $Wanted, $ScreenText)
    $phases = @()
    foreach ($ph in $Catalogue) {
        if (-not $Wanted.ContainsKey($ph.n)) { continue }
        $entry = if ($ScreenText.ContainsKey($ph.n)) { $ScreenText[$ph.n] } else { $null }
        # The app drops an item with no text, so the phase's own item text is never left empty.
        $fallbackText = $ph.label -replace '^Phase \d+ - ', ''
        if (-not $fallbackText) { $fallbackText = "Phase $($ph.n)" }
        $itemText = if ($entry -and $entry.Text) { $entry.Text } else { $fallbackText }
        $itemDetail = if ($entry) { $entry.Detail } else { "" }
        # A phase's catalogue entry can name the group's heading; without one, a label that
        # opens with the phase number is headed with the number alone, and any other label is
        # used whole.
        $heading = $ph.label
        if ($ph.ContainsKey("heading")) { $heading = $ph.heading }
        elseif ($ph.label -match '^(Phase \d+) - ') { $heading = $Matches[1] }
        $phase = [pscustomobject]@{
            Phase   = $ph.n
            Heading = $heading
            Key     = ""
            Text    = $itemText
            Detail  = $itemDetail
            State   = "pending"
            Items   = @()
        }
        if ($entry -and $entry.Steps) {
            if ($entry.Steps.Count -eq 1) {
                # A phase with one step shows that step as its own item.
                $phase.Key = $entry.Steps[0].Key
                if ($entry.Steps[0].Text) { $phase.Text = $entry.Steps[0].Text }
                $phase.Detail = $entry.Steps[0].Detail
            } else {
                if ($entry["Item"]) { $phase.Text = $entry["Item"] }
                $phase.Detail = ""
                foreach ($sub in $entry.Steps) {
                    $phase.Items += [pscustomobject]@{
                        Key    = $sub.Key
                        Text   = $sub.Text
                        Detail = $sub.Detail
                        State  = "pending"
                    }
                }
            }
        }
        $phases += $phase
    }
    return ,$phases
}

# Marks the start of a phase: its first item is the one running now. A phase that
# owns several steps ticks its own as the work reaches them, and a phase whose steps
# were already finished before the loop (the OTA guard) is left alone.
function Start-SetupScreenPhase {
    param([int]$Number)
    if ($script:SetupScreenSettledPhases.ContainsKey($Number)) { return }
    $script:SetupScreenPhase = $Number
    $phase = @($script:SetupScreenSteps | Where-Object { $_.Phase -eq $Number })[0]
    if (-not $phase) { return }
    $item = if ($phase.Items.Count -gt 0) { $phase.Items[0] } else { $phase }
    $item.State = "active"
}

# Marks the end of the phase that is running: every step it owns is done by then, except
# one the run left skipped.
function Complete-SetupScreenPhase {
    $phase = @($script:SetupScreenSteps | Where-Object { $_.Phase -eq $script:SetupScreenPhase })[0]
    if ($phase) {
        $items = if ($phase.Items.Count -gt 0) { $phase.Items } else { @($phase) }
        foreach ($step in $items) {
            if ($step.State -ne "skipped") { $step.State = "done" }
        }
    }
    $script:SetupScreenPhase = 0
}

# Sets one of a phase's steps by its key. A key that is not on the checklist is
# reported: it means the step table and the phase have drifted apart.
function Set-SetupScreenStep {
    param([int]$Phase, [string]$Key, [string]$State)
    $phaseItem = @($script:SetupScreenSteps | Where-Object { $_.Phase -eq $Phase })[0]
    $step = $null
    if ($phaseItem) {
        if ($phaseItem.Items.Count -gt 0) {
            $step = @($phaseItem.Items | Where-Object { $_.Key -eq $Key })[0]
        } elseif ($phaseItem.Key -eq $Key) {
            $step = $phaseItem
        }
    }
    if (-not $step) {
        Write-Bad "The checklist has no step '$Key' in phase $Phase."
        return
    }
    $step.State = $State
    Update-SetupScreen
}

# Settles a phase whose steps are all decided before the loop reaches it: the OTA guard
# is set up ahead of the phases, so the loop must not put its steps back to running. The
# steps are marked done, or skipped when the run left the phase's work undone.
function Settle-SetupScreenPhase {
    param([int]$Number, [switch]$Skipped)
    $state = if ($Skipped) { "skipped" } else { "done" }
    $phase = @($script:SetupScreenSteps | Where-Object { $_.Phase -eq $Number })[0]
    if ($phase) {
        $items = if ($phase.Items.Count -gt 0) { $phase.Items } else { @($phase) }
        foreach ($step in $items) { $step.State = $state }
    }
    $script:SetupScreenSettledPhases[$Number] = $true
    Update-SetupScreen
}

# The item that is running now: each phase's own steps when it has any, otherwise the phase
# itself. $null when nothing is running.
function Get-SetupScreenActiveStep {
    foreach ($phase in $script:SetupScreenSteps) {
        $items = if ($phase.Items.Count -gt 0) { $phase.Items } else { @($phase) }
        $active = @($items | Where-Object { $_.State -eq "active" })
        if ($active.Count -gt 0) { return $active[0] }
    }
    return $null
}

# Sends the checklist's current state to the Portal. A failure is reported but
# never stops the run.
function Update-SetupScreen {
    param([string]$ErrorText = "", [switch]$Finished)
    if (-not $script:SetupScreenLive) { return }
    $detail = ""
    $active = Get-SetupScreenActiveStep
    if ($active) { $detail = $active.Detail }
    if ($Finished) { $detail = "All done." }
    $groups = @()
    foreach ($phase in $script:SetupScreenSteps) {
        $items = @()
        foreach ($step in $phase.Items) {
            $items += '{"text":' + (ConvertTo-ScreenJsonString $step.Text) + ',"state":"' + $step.State +
                      '","detail":' + (ConvertTo-ScreenJsonString $step.Detail) + '}'
        }
        $item = '{"text":' + (ConvertTo-ScreenJsonString $phase.Text) + ',"state":"' + $phase.State +
                '","detail":' + (ConvertTo-ScreenJsonString $phase.Detail)
        if ($items.Count -gt 0) { $item = $item + ',"items":[' + ($items -join ',') + ']' }
        $item = $item + '}'
        $heading = "Phase $($phase.Phase)"
        if ($phase.PSObject.Properties["Heading"] -and $phase.Heading) { $heading = $phase.Heading }
        $groups += '{"title":' + (ConvertTo-ScreenJsonString $heading) +
                   ',"items":[' + $item + ']}'
    }
    $finishedText = if ($Finished) { "true" } else { "false" }
    $json = '{"title":' + (ConvertTo-ScreenJsonString $script:SetupScreenTitle) + ',"groups":[' + ($groups -join ',') + '],' +
            '"detail":' + (ConvertTo-ScreenJsonString $detail) +
            ',"error":' + (ConvertTo-ScreenJsonString $ErrorText) +
            ',"finished":' + $finishedText + '}'
    $payload = "'" + $json.Replace('"', '\"') + "'"
    $r = Invoke-AdbQuiet shell "am start -n $($script:SetupScreenPackage)/.SetupActivity --es state $payload"
    if ($r.Code -ne 0) {
        Write-Notice "Could not update the Portal's setup screen: $($r.Output)"
    }
}

# Puts the checklist back in front without changing it: the app shows the state it
# already holds, which is quicker than waiting for the screen to come back by itself.
function Show-SetupScreen {
    if (-not $script:SetupScreenLive) { return }
    $r = Invoke-AdbQuiet shell "am start -n $($script:SetupScreenPackage)/.SetupActivity"
    if ($r.Code -ne 0) {
        Write-Notice "Could not show the Portal's setup screen: $($r.Output)"
    }
}

# Counts the Portal down to a restart this script is about to make, so the screen
# says why it is going dark. A restart that is one of the checklist's own steps needs
# no reason: the screen already says what that step does. The countdown is not part of
# the checklist itself. Every count carries a token, and the screen's own "Reboot now"
# button logs that token back, so a press ends the count and the caller's restart
# happens at once.
function Show-SetupScreenCountdown {
    param([string]$Reason = "", [int]$Seconds = 10)
    if (-not $script:SetupScreenLive) { return }
    $token = [guid]::NewGuid().ToString("N")
    for ($n = $Seconds; $n -ge 1; $n--) {
        $text = "Rebooting in $n..."
        Write-Host $text
        $extras = "--es countdown '$text' --es countdowntoken '$token'"
        if ($Reason) { $extras = "$extras --es countdownreason '$Reason'" }
        $null = Invoke-AdbQuiet shell "am start -n $($script:SetupScreenPackage)/.SetupActivity $extras"
        Start-Sleep -Seconds 1
        if (Test-SetupScreenRebootNow $token) {
            Write-Host "The Portal asked to restart now."
            return
        }
    }
}

# True when the Portal's screen asked for the restart to happen now. The app logs the
# countdown's own token, so a press from an earlier count is never taken for this one.
function Test-SetupScreenRebootNow {
    param([string]$Token)
    if (-not $Token) { return $false }
    $log = (Invoke-AdbQuiet shell "logcat -d -s PortalSetupScreen:I").Output
    return [bool]($log -match ("REBOOT_NOW token=" + [regex]::Escape($Token)))
}

# True when the Portal has a Wi-Fi address right now. The cached address is cleared first, so
# the answer is the Portal's state now, which is what a step that needs it on a network asks.
function Test-PortalWifiAddress {
    $script:PortalIp = $null
    return [bool](Get-PortalIp)
}

# The package of the activity in front on the Portal, or "" when the Portal did not answer.
# Two reads, because firmware prints the line differently: the activity dump's resumed activity,
# and the window dump's focused app when that line is not there.
function Get-PortalForegroundPackage {
    $r = Invoke-AdbQuiet shell "dumpsys activity activities"
    if ($r.Code -eq 0 -and $r.Output -match '(?m)^\s*(?:m|top)?ResumedActivity[:=].*?\s([\w.]+)/[\w.$]+') {
        return $Matches[1]
    }
    $r = Invoke-AdbQuiet shell "dumpsys window"
    if ($r.Code -eq 0 -and $r.Output -match '(?m)^\s*mFocusedApp=.*?\s([\w.]+)/[\w.$]+') {
        return $Matches[1]
    }
    return ""
}

# True while the Portal's own settings app is the activity in front. The app is the one the
# question's Open settings button opens, so its package is read from the Portal rather than
# assumed. A read that fails counts as not in front, which only means the question is put
# again the way it was before.
function Test-PortalSettingsInFront {
    $resolved = (Invoke-AdbQuiet shell "cmd package resolve-activity --brief -a android.settings.WIFI_SETTINGS").Output
    $settings = if ($resolved -match '([\w.]+)/[\w.$]+') { $Matches[1] } else { "com.android.settings" }
    return ((Get-PortalForegroundPackage) -eq $settings)
}

# Asks the user to put the Portal on a Wi-Fi network, on the Portal's own screen, and waits for
# the app's answer: Open settings opens the Portal's Wi-Fi settings and the wait goes on until the
# Portal has a Wi-Fi address, and Cancel stops the run. The box's own wording is the internet one;
# the wait here is for the address, because that is what a step that asks for it needs. A box whose
# wait runs out is put again with a fresh token, so the user decides when to give up, but never
# while the Portal's settings app is in front: that box would pull the user off the network screen
# they are typing on, so the wait goes on and the box comes back when they return. Returns $true
# when the Portal has a Wi-Fi address, and $false when the run should stop instead: the user
# canceled, or the Portal's screen is not up. A question that cannot be asked or answered -- it
# cannot be put on the screen, the Portal stops answering ADB, or no answer comes -- stops the run
# with its own message, so the user is never told to join a network when that is not what is wrong.
function Show-PortalNeedsWifi {
    param([int]$TimeoutSeconds = 60, [int]$AnswerTimeoutSeconds = 120)
    if (-not $script:SetupScreenLive) {
        Write-Notice "The Portal's screen is not showing the checklist, so the question was not put on it."
        return $false
    }
    $activity = "am start -n $($script:SetupScreenPackage)/.SetupActivity"
    while ($true) {
        $token = [guid]::NewGuid().ToString("N")
        $r = Invoke-AdbQuiet shell "$activity --es dialog needs_internet --es dialogtoken '$token'"
        if ($r.Code -ne 0) {
            throw ("The question asking the Portal to join a Wi-Fi network could not be put on its screen: " +
                   "$($r.Output)`nMake sure the Portal is switched on and showing its screen, then run the script again.")
        }
        Write-Notice "The Portal has no Wi-Fi address. On the Portal's screen, tap Open settings and join a Wi-Fi network."
        $answer = ""
        $answerDeadline = (Get-Date).AddSeconds($AnswerTimeoutSeconds)
        while (-not $answer) {
            Start-Sleep -Seconds 2
            if ((Invoke-AdbQuiet get-state).Output -ne "device") {
                throw ("The Portal stopped answering ADB while the question was on its screen, so the answer was never " +
                       "read. Check the USB cable and that the Portal is switched on, then run the script again.")
            }
            $log = (Invoke-AdbQuiet shell "logcat -d -s PortalSetupScreen:I").Output
            if ($log -match "DIALOG_RESULT token=$token action=(settings|cancel)") {
                $answer = $Matches[1]
            } elseif ((Get-Date) -ge $answerDeadline) {
                $null = Invoke-AdbQuiet shell "$activity --es dialog none"
                throw ("The Portal did not answer the question on its screen within $AnswerTimeoutSeconds seconds, so the run " +
                       "was stopped. The question may have closed without an answer; run the script again and answer it on " +
                       "the Portal's screen.")
            }
        }
        if ($answer -eq "cancel") {
            $null = Invoke-AdbQuiet shell "$activity --es dialog none"
            return $false
        }
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        $wentToSettings = $false
        while ($true) {
            if (Test-PortalWifiAddress) {
                $null = Invoke-AdbQuiet shell "$activity --es dialog none"
                Show-SetupScreen
                return $true
            }
            if (Test-PortalSettingsInFront) {
                $wentToSettings = $true
            } elseif ($wentToSettings -or (Get-Date) -ge $deadline) {
                break
            }
            Start-Sleep -Seconds 3
        }
        Write-Notice "The Portal still has no Wi-Fi address."
    }
}

# Installs the checklist app. Any failure is reported loudly and the run goes on.
function Install-SetupScreen {
    if (-not (Test-Path -LiteralPath $script:SetupScreenApk)) {
        Write-Bad "Missing the setup screen APK: $($script:SetupScreenApk)"
        Write-Bad "The run continues; the Portal's screen will not show the checklist."
        return
    }
    $r = Invoke-AdbQuiet install -r $script:SetupScreenApk
    if (($r.Code -ne 0 -or $r.Output -notmatch 'Success') -and $r.Output -match '(?i)verification') {
        # A Portal Meta's verifier still guards refuses apps Meta did not sign, so
        # the retry needs that check off. A run that selects no later phase which
        # turns it off is left with it off (a launcher run on phase 1, say). A
        # caller that puts the state back has to read it first.
        Write-Notice "The Portal's app verifier refused the setup screen; turning it off and retrying."
        Disable-AppVerifier
        $r = Invoke-AdbQuiet install -r $script:SetupScreenApk
    }
    if ($r.Code -ne 0 -or $r.Output -notmatch 'Success' -or -not (Test-PackageInstalled $script:SetupScreenPackage)) {
        Write-Bad "Could not install the setup screen: $($r.Output)"
        Write-Bad "The run continues; the Portal's screen will not show the checklist."
        return
    }
    $script:SetupScreenLive = $true
    Write-Ok "The Portal's screen is showing the checklist."
}

# Puts the checklist on the Portal before the phases run, once the device is found.
function Start-SetupScreen {
    try {
        Resolve-Serial
        if (-not (Wait-PortalReady -TimeoutSeconds 120)) {
            Write-Bad "The Portal is not ready, so the setup screen was not installed."
            return
        }
        Install-SetupScreen
        Update-SetupScreen
    } catch {
        Write-Bad "Could not start the setup screen: $($_.Exception.Message)"
        Write-Bad "The run continues; the Portal's screen will not show the checklist."
    }
}

# How often a beat goes out, and how old a beat may get before it is killed. The period
# keeps the beats inside the screen's fifteen-second silence; the age limit is far longer,
# so a slow beat still lands, and beats that never finish cannot pile up.
$script:SetupScreenBeatPeriodMs = 5000
$script:SetupScreenBeatMaxAgeMs = 30000
# The property the beat stamps; the screen watches it for changes on a thread of its own.
$script:SetupScreenBeatProperty = "debug.portal.beat"

# Keeps the checklist alive while a run is in progress: a beat now, then one every five
# seconds, stamped from inside this process so a killed launcher leaves nothing behind. Each
# beat goes out on its own schedule, so a slow one delays nothing; one still going when it
# is too old is killed so the beats cannot pile up, and a stop kills every one still
# running. Does nothing when the screen is not showing the checklist; trouble is reported
# and the run goes on.
function Start-SetupScreenHeartbeat {
    if (-not $script:SetupScreenLive) { return }
    if ($script:SetupScreenHeartbeat) { return }
    try {
        $adb = Get-AdbPath
        if (-not $adb) { return }
        $beater = [powershell]::Create()
        $script:SetupScreenHeartbeat = $beater
        $null = $beater.AddScript({
            param($AdbPath, $DeviceArgs, $Property, $PeriodMs, $MaxAgeMs)
            $info = New-Object System.Diagnostics.ProcessStartInfo
            $info.FileName = $AdbPath
            $info.UseShellExecute = $false
            $info.CreateNoWindow = $true
            $info.RedirectStandardOutput = $true
            $info.RedirectStandardError = $true
            $running = New-Object System.Collections.ArrayList
            try {
                while ($true) {
                    try {
                        # Every beat carries a new value; the screen treats a change in the
                        # property as the computer being alive.
                        $info.Arguments = (@($DeviceArgs) -join ' ') + " shell `"setprop $Property $([DateTime]::UtcNow.Ticks)`""
                        $beat = New-Object System.Diagnostics.Process
                        $beat.StartInfo = $info
                        $null = $beat.Start()
                        $null = $running.Add([pscustomobject]@{ Beat = $beat; Age = [System.Diagnostics.Stopwatch]::StartNew() })
                        # A beat whose output is never read blocks once the pipe fills
                        # (about 4 KB), so the text is read and thrown away.
                        $beat.BeginOutputReadLine()
                        $beat.BeginErrorReadLine()
                    } catch { }
                    foreach ($live in @($running)) {
                        if ($live.Beat.HasExited -or $live.Age.ElapsedMilliseconds -ge $MaxAgeMs) {
                            try { if (-not $live.Beat.HasExited) { $live.Beat.Kill() } } catch { }
                            try { $live.Beat.Dispose() } catch { }
                            $null = $running.Remove($live)
                        }
                    }
                    Start-Sleep -Milliseconds $PeriodMs
                }
            } finally {
                foreach ($live in @($running)) {
                    try { if (-not $live.Beat.HasExited) { $live.Beat.Kill() } } catch { }
                    try { $live.Beat.Dispose() } catch { }
                }
            }
        }).AddArgument($adb).AddArgument(@(Get-DeviceArgs)).AddArgument($script:SetupScreenBeatProperty).AddArgument($script:SetupScreenBeatPeriodMs).AddArgument($script:SetupScreenBeatMaxAgeMs)
        $null = $beater.BeginInvoke()
    } catch {
        Stop-SetupScreenHeartbeat
        Write-Bad "Could not start the beat that keeps the Portal's setup screen alive: $($_.Exception.Message)"
        Write-Bad "The run continues; the screen may close itself while the run is quiet."
    }
}

# Stops the beat. Safe to call when none is running, or more than once.
function Stop-SetupScreenHeartbeat {
    $beater = $script:SetupScreenHeartbeat
    if (-not $beater) { return }
    $script:SetupScreenHeartbeat = $null
    try { $beater.Stop() } catch { }
    try { $beater.Dispose() } catch { }
}

# The Portal's checklist when a run fails: the reason goes on the screen, and the app
# marks the step it was showing as the one that failed. The state carries no item list, so
# the app keeps the ticks it already has. The app stays installed, so the reason is still
# there until a run that works takes the screen away.
function Show-SetupScreenFailure {
    param([string]$ErrorText)
    if (-not $script:SetupScreenLive) { return }
    $json = '{"title":' + (ConvertTo-ScreenJsonString $script:SetupScreenTitle) +
            ',"error":' + (ConvertTo-ScreenJsonString $ErrorText) + '}'
    $payload = "'" + $json.Replace('"', '\"') + "'"
    $r = Invoke-AdbQuiet shell "am start -n $($script:SetupScreenPackage)/.SetupActivity --es state $payload"
    if ($r.Code -ne 0) {
        Write-Notice "Could not update the Portal's setup screen: $($r.Output)"
    }
}

# Shows the finished checklist for a moment, then removes the app so the Portal
# goes back to its normal screen. Removing it never fails the run.
function Complete-SetupScreen {
    Stop-SetupScreenHeartbeat
    if ($script:SetupScreenLive) {
        Update-SetupScreen -Finished
        Start-Sleep -Seconds 3
    }
    $r = Invoke-AdbQuiet uninstall $script:SetupScreenPackage
    if ($r.Code -eq 0 -and $r.Output -match 'Success') {
        Write-Host "The Portal's setup screen was removed."
    } elseif ($r.Output -notmatch '(?i)(unknown package|not installed)') {
        Write-Bad "Could not remove the Portal's setup screen: $($r.Output)"
    }
}
