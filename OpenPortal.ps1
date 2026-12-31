<#
.SYNOPSIS
    Provision the Meta Portal+ (aloha) to run the latest Google Services with the
    privileges it needs, using the root exploit.

.DESCRIPTION
    GOAL: get the latest Google Play Services supported on this hardware working
    by using the exploit to give it the signature|privileged permissions it needs
    (MANAGE_USERS above all). This is NOT about restoring the old stub / old-GMS /
    disabled-components workaround.

    Cumulative, idempotent, re-runnable: each run brings the Portal up to the
    highest implemented AND verified phase, so it is the single "get back to the
    last verified step" command. New phases are appended as they are proven.

    Implemented phases
      1  Root exploit provisioned + TCP 5555 wireless-adb recovery channel
         (persist.adb.tcp.port=5555). Verified end to end: property set, adbd
         listening on 5555, and a working shell over `adb connect`.
      2  Install the latest Google Play Services supported on this hardware,
         with the real GSF and Play Store it needs. No stub. Play Services is
         then exempted from battery optimization, so Android does not shut it
         down in the background.
      3  Use the exploit to grant the Google apps the signature|privileged
         permissions they need (MANAGE_USERS etc.).
      4  Disable Meta's FacebookAppVerifier so the Play Store can install apps
         (INSTALL_FAILED_VERIFICATION_FAILURE otherwise), and confirm the grant
         holds for com.google.android.gms and com.android.vending.
      5  Install the genuine, unmodified Messenger (com.facebook.orca) with no
         rename/re-sign workaround. Uses the exploit to put presence's OWN cert
         first in its past-signature list, then Messenger's cert, so presence
         keeps its identity (other Facebook apps still trust it) while Android's
         duplicate-permission check accepts Messenger. Android refuses to replace
         the older patched Messenger, signed with the patch tool's own key, so
         the run asks before removing that copy and installs the genuine one once
         it is gone. Declining the install skips only the install; declining the
         removal leaves the copy as it is. The patch is applied either way.
      6  Block Meta's OTA updates on the Portal itself with the DNS guard
         (dev.portal.dnsguard): it runs as a VPN that answers the update names
         with NXDOMAIN, and it is kept running by the always-on VPN setting.
         Asked for before it runs; declining leaves the updates alone.
      7  Allow Meta's OTA updates again: stop the guard and put the Private DNS
         and always-on VPN settings back the way Phase 6 found them. Opt-in
         only, run with -Phases 7.

    Every phase is safe to run again: if the target state already holds, the
    phase is skipped and reported as already-satisfied.

.PARAMETER Phases
    Comma-separated list of phases to run. Default runs all of them
    (1,2,3,4,5,6). A phase that isn't listed is skipped: its heading is printed
    followed by a single "[Skipped]" line. Example: -Phases 1,2,5 runs 1, 2 and
    5, skipping 3 and 4. Phase 7 is available but never runs by default, because
    it turns the OTA guard back off.

.PARAMETER Serial
    adb serial of the Portal (USB). Auto-detected when omitted.

.PARAMETER ToolRoot
    Path to the portal-root-kiosk-satellite-main checkout (holds the provisioner).

.PARAMETER LogRoot
    Directory for per-run provisioner logs.

.PARAMETER Attempts
    Max exploit attempts passed to the provisioner (1..100). Default 12.

.PARAMETER Rebuild
    Check the payload-build requirements. The build is Linux only and this
    Windows launcher cannot run it, so -Rebuild stops with the requirements
    instead of building. Off by default, which uses the prebuilt payloads in the
    repo and is what you want for a quick restore. To rebuild, run the Makefiles
    under portal-root-kiosk-satellite-main (exploit-corepattern and
    uid1000-helper) on a Linux host (WSL counts), then run OpenPortal without
    -Rebuild.

.PARAMETER SimulateFailure
    Diagnostic only. After the Portal's checklist screen is up, stop the run with a
    failure on the first phase it reaches, instead of doing that phase's work, so the
    Portal's failure screen and its Exit button can be checked on demand. Use it with
    -Phases 2, which needs no build tools, to do that without changing the Portal. Off
    by default.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\OpenPortal.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\OpenPortal.ps1 -Serial 818PGA02P1200D15

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\OpenPortal.ps1 -Phases 1,2,5
#>
[CmdletBinding()]
param(
    [string]$Phases = "1,2,3,4,5,6",
    [string]$Serial = "",
    [string]$ToolRoot = "",
    [string]$LogRoot = "$env:LOCALAPPDATA\Temp\opencode\portal-provision",
    [int]$Attempts = 12,
    [switch]$Rebuild,
    [switch]$SimulateFailure,

    # Phase 2 inputs (real Google stack; no stub). Empty = auto-find in -PlayDir,
    # then a bundled "stack" folder, then Downloads\play.
    [string]$PlayDir = "",
    [string]$GmsApk = "",
    [string]$GsfApk = "",
    [string]$GsfLoginApk = "",
    [string]$VendingBundle = "",

    # Phase 3: packages whose signing cert is injected as a PERMISSION-capable
    # past signature of the framework. All the Google apps share one cert, so
    # naming any one of them injects the same cert.
    [string]$GrantPackages = "com.google.android.gms",

    # Phase 5 inputs: the genuine com.facebook.orca APK (downloaded if absent),
    # and where to look for it. Java and apksig (both auto-fetched if missing)
    # are used to read APK signing certs.
    [string]$MessengerApk = "",
    [string]$MessengerDir = "$env:USERPROFILE\Downloads",
    [string]$SdkRoot = ""
)

$ErrorActionPreference = "Stop"

# Default the exploit checkout to the copy bundled next to this script.
if (-not $ToolRoot) { $ToolRoot = Join-Path $PSScriptRoot "portal-root-kiosk-satellite-main" }

$script:Serial = $Serial
$script:PortalIp = $null
$script:PythonExe = "python"

# Shared helpers (console output, dependency bootstrap, adb plumbing) live here:
. (Join-Path $PSScriptRoot "tools\OpenPortalTools.ps1")

$script:DepsDir = Join-Path $PSScriptRoot "deps"

# Where the exploit's helper puts its copy of Google Services Framework's database.
# The provisioner writes it there; its name is COREPATTERN_GSF_DB_REMOTE.
$script:GsfDbRemote = "/data/local/tmp/portal-gsf-db"

# The device's root route, asked of the provisioner once and remembered, and whether
# this run has already asked the user about making the ID copy.
$script:PortalRootRoute = $null
$script:GsfIdCopyAsked = $false

# Where a device is registered so the Play Store will install apps on it.
$script:PlayProtectUrl = "https://www.google.com/android/uncertified"


function Assert-RebuildToolchain {
    $sdk = Get-AndroidSdkRoot

    $makeCmd = Get-Command make -CommandType Application -ErrorAction SilentlyContinue
    $makePath = if ($makeCmd) { $makeCmd.Source } else { $null }

    $javac = Get-Command javac -CommandType Application -ErrorAction SilentlyContinue
    $jarTool = Get-Command jar -CommandType Application -ErrorAction SilentlyContinue
    $keytool = Get-Command keytool -CommandType Application -ErrorAction SilentlyContinue
    $jdkFound = [bool]($javac -and $jarTool -and $keytool)
    $jdkPath = if ($jdkFound) { Split-Path $javac.Source -Parent } else { $null }

    # Each tool is accepted in the Unix form the Linux build uses or the Windows
    # form an installed SDK ships, so this list reports what the machine has.
    # Whether it can build here is the separate Linux host line below.
    $toolNames = @{
        aapt      = @("aapt", "aapt.exe")
        apksigner = @("apksigner", "apksigner.bat", "apksigner.exe")
        zipalign  = @("zipalign", "zipalign.exe")
        d8        = @("d8", "d8.bat", "d8.exe")
    }

    $ndkPath = $null
    $ndkCandidates = @()
    foreach ($name in @("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK")) {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ($value) { $ndkCandidates += $value }
    }
    # Only the version the provisioner defaults to counts, so a different NDK
    # sitting in the SDK is not reported as the one a build would use.
    if ($sdk) { $ndkCandidates += (Join-Path $sdk "ndk/28.2.13676358") }
    $bundledNdk = Join-Path $script:DepsDir "ndk"
    foreach ($candidate in $ndkCandidates) {
        if (-not $candidate -or -not (Test-Path -LiteralPath $candidate)) { continue }
        if ($candidate -ieq $bundledNdk) { continue }
        if (Test-Path -LiteralPath (Join-Path $candidate "toolchains/llvm/prebuilt")) {
            $ndkPath = $candidate
            break
        }
    }

    $androidJarPath = $null
    if ($env:ANDROID_JAR -and (Test-Path -LiteralPath $env:ANDROID_JAR)) {
        $androidJarPath = $env:ANDROID_JAR
    } elseif ($sdk) {
        $candidate = Join-Path $sdk "platforms/android-36/android.jar"
        if (Test-Path -LiteralPath $candidate) { $androidJarPath = $candidate }
    }

    $buildToolsDir = $null
    if ($env:BUILD_TOOLS -and (Test-Path -LiteralPath $env:BUILD_TOOLS)) {
        $buildToolsDir = $env:BUILD_TOOLS
    } elseif ($sdk) {
        $candidate = Join-Path $sdk "build-tools/37.0.0"
        if (Test-Path -LiteralPath $candidate) { $buildToolsDir = $candidate }
    }
    $buildToolsPath = $null
    if ($buildToolsDir) {
        $d8Path = $null
        $d8Usable = $true
        if ($env:D8) {
            # The override has to be a d8 of an accepted shape, the same rule the
            # folder search below uses.
            $override = Get-Item -LiteralPath $env:D8 -ErrorAction SilentlyContinue
            if ($override -and ($toolNames["d8"] -contains $override.Name)) {
                $d8Path = $override.FullName
            } else {
                $d8Usable = $false
            }
        }
        if (-not $d8Path -and $d8Usable) {
            $d8Path = Test-AnyFile $buildToolsDir $toolNames["d8"]
        }
        if ($d8Path) {
            $toolsFound = $true
            foreach ($tool in @("aapt", "apksigner", "zipalign")) {
                if (-not (Test-AnyFile $buildToolsDir $toolNames[$tool])) {
                    $toolsFound = $false
                    break
                }
            }
            if ($toolsFound) { $buildToolsPath = $buildToolsDir }
        }
    }

    # The payload build is Linux only, so a Windows host can show every tool as
    # present and still not be able to build. That is reported as its own
    # requirement, and the path uses forward slashes so it resolves on Linux too.
    $linuxCompiler = $null
    if ($ndkPath) {
        $candidate = Join-Path $ndkPath "toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang"
        if (Test-Path -LiteralPath $candidate) { $linuxCompiler = $candidate }
    }
    $isLinuxHost = $false
    if (Get-Variable -Name IsLinux -Scope Global -ErrorAction SilentlyContinue) {
        $isLinuxHost = [bool]$IsLinux
    }
    $linuxHostReady = $isLinuxHost -and [bool]$linuxCompiler

    $lines = @(
        "-Rebuild compiles the exploit payloads from source, but the build is",
        "Linux only. OpenPortal normally uses the prebuilt payloads in the repo, so",
        "this is only needed if you changed the exploit or helper source.",
        "",
        "OpenPortal provides these automatically:",
        "  [x] adb",
        "  [x] Python",
        "  [x] Java runtime (JRE)",
        "  [x] apksig",
        "",
        "-Rebuild needs these on the build host:",
        (Format-CheckLine ([bool]$makePath) "GNU Make" $makePath),
        (Format-CheckLine $jdkFound "JDK (javac, jar, keytool)" $jdkPath),
        (Format-CheckLine ([bool]$ndkPath) "Android NDK" $ndkPath),
        (Format-CheckLine ([bool]$androidJarPath) "Android SDK Platform 36 (android.jar)" $androidJarPath),
        (Format-CheckLine ([bool]$buildToolsPath) "Android SDK Build Tools 37.0.0 (aapt, zipalign, apksigner, d8)" $buildToolsPath),
        "",
        "-Rebuild also needs a Linux build host:",
        (Format-CheckLine $linuxHostReady "Linux with the NDK's linux-x86_64 toolchain" $linuxCompiler),
        "",
        "The native payloads are built with the NDK's linux-x86_64 toolchain. This",
        "Windows launcher only has Windows tools, so -Rebuild cannot run the build",
        "here. Build on a Linux host (WSL counts) with the Makefiles under",
        "portal-root-kiosk-satellite-main (exploit-corepattern and uid1000-helper),",
        "then run OpenPortal without -Rebuild to use the prebuilt payloads."
    )
    throw ($lines -join [Environment]::NewLine)
}


# Highest-version com.google.android.gms_<x.y.z>* in a directory (not mtime).
function Get-NewestGms {
    param([string]$Directory)
    if (-not $Directory -or -not (Test-Path -LiteralPath $Directory)) { return $null }
    $best = $null; $bestVer = $null
    foreach ($f in (Get-ChildItem -LiteralPath $Directory -File -ErrorAction SilentlyContinue)) {
        if ($f.Name -match '\.(xapk|apkm)$') { continue }   # a bundle container, not the APK
        if ($f.Name -match "com\.google\.android\.gms_(\d+\.\d+\.\d+)") {
            if (-not (Test-IsZip $f.FullName)) { continue }
            $v = [version]$Matches[1]
            if (-not $bestVer -or $v -gt $bestVer) { $bestVer = $v; $best = $f.FullName }
        }
    }
    return $best
}


# Google Services Framework writes the database that holds the device's GSF ID only
# once Google Services has run, and Android does not start an app nobody has opened.
# Opening the Play Store once clears that, so Google Services starts and writes the
# database the exploit's copy of it reads. Best effort: a Play Store that will not
# open, or Google Services that does not start, is reported and the run carries on.
function Start-PortalGoogleApps {
    param([int]$TimeoutSeconds = 60)
    Write-Host "Opening the Play Store once so Google Services starts and writes its device ID."
    $r = Invoke-AdbQuiet shell "monkey -p com.android.vending -c android.intent.category.LAUNCHER 1"
    $opened = $r.Code -eq 0 -and $r.Output -notmatch "(?i)(no activities found|aborted)"
    $started = $false
    if ($opened) {
        # The gservices process is the proof it ran: it starts to serve the provider that
        # keeps the database, so its arrival means the database is there. The gapps
        # process can already be running before the database exists, so it proves nothing.
        # An adb error can name the device with digits, so only a list of process IDs counts.
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while ($true) {
            $pids = Invoke-AdbQuiet shell "pidof com.google.process.gservices"
            $pidsText = "$($pids.Output)".Trim()
            if ($pids.Code -eq 0 -and $pidsText -match '^\d+(\s+\d+)*$') { $started = $true; break }
            if ((Get-Date) -ge $deadline) { break }
            Start-Sleep -Seconds 3
        }
    }
    $null = Invoke-AdbQuiet shell input keyevent KEYCODE_HOME
    Show-SetupScreen
    if (-not $opened) {
        Write-Notice "The Play Store did not open, so the Portal's ID may not be readable yet."
    } elseif (-not $started) {
        Write-Notice "Google Services did not start, so the Portal's ID may not be readable yet."
    }
}


# The log folder for the phase that is running. Every phase gets a fresh one, and
# any failure -- even one that happens before the provisioner starts -- is written
# into it, so a failed run always leaves something to read.
$script:LogDir = $null


# ---------------------------------------------------------------------------
# Phase 1 - root exploit + TCP 5555 recovery channel
# ---------------------------------------------------------------------------
function Invoke-Phase1 {
    Write-Phase "Phase 1 - root exploit + TCP 5555 recovery channel"

    $provisioner = Join-Path $ToolRoot "tools\provision_portal.py"
    if (-not (Test-Path $provisioner)) { throw "Provisioner not found: $provisioner" }

    Resolve-Serial
    Write-Host "Device serial: $($script:Serial)"

    # Pre-flight: the exploit's first act is to connect to the Portal. Make sure
    # it is connected AND finished booting, with a clear message if it is not.
    if (-not (Wait-PortalReady -TimeoutSeconds 120)) {
        Write-AdbRecoveryHint
        throw "The Portal is not ready (ADB not connected, or still booting)."
    }
    Write-Host "Model:         $(Invoke-Adb shell getprop ro.product.model)"
    Write-Host "Fingerprint:   $(Invoke-Adb shell getprop ro.build.fingerprint)"

    if (Wait-RecoveryChannel -TimeoutSeconds 15) {
        Write-Ok "Already at step 1 (persist.adb.tcp.port=5555 and a TCP shell works). Skipping."
        return
    }

    # This phase needs the Portal on Wi-Fi: the recovery channel it sets up rides on the
    # Wi-Fi address, and the check after the run needs that address too. A Portal with no
    # address is stopped here, with the question put on its own screen.
    if (-not (Get-PortalIp)) {
        if (-not (Show-PortalNeedsWifi)) {
            throw ("The run was stopped: this step needs the Portal on a Wi-Fi network. " +
                   "Join a Wi-Fi network on the Portal, then run the script again.")
        }
        $script:PortalIp = $null
    }

    # This launcher always uses the prebuilt payloads; the provisioner is passed
    # --skip-build below.
    Assert-BuildOutputs

    $logDir = $script:LogDir
    Write-Notice "This runs the kernel exploit and reboots the Portal a few times. Keep USB connected."

    $pyArgs = @($provisioner, "--serial", $script:Serial, "--persistent-wireless-adb",
                "--attempts", $Attempts, "--log-dir", $logDir)
    $pyArgs += "--skip-build"
    # The provisioner ticks this phase's five steps on the Portal's checklist, counts
    # the Portal down before each restart and shows the checklist again right after
    # it, so it needs the app's package.
    if ($script:SetupScreenLive) { $pyArgs += @("--screen-package", $script:SetupScreenPackage, "--screen-steps") }

    $r = Invoke-Provisioner -PyArgs $pyArgs -LogDir $logDir
    if ($r.Code -ne 0) {
        Write-AdbRecoveryHint
        throw "Provisioner failed: $($r.Error)  (exit $($r.Code); full output in $logDir\provisioner.log)"
    }

    # Re-read state after the provisioner's reboots. Give the channel time to
    # come back (wlan0 IP + adbd's TCP listener) rather than failing instantly.
    $script:PortalIp = $null
    if (-not (Wait-PortalReady -TimeoutSeconds 180)) {
        Write-AdbRecoveryHint
        throw "Phase 1 did not verify: the Portal did not come back after the exploit."
    }
    if (-not (Wait-RecoveryChannel -TimeoutSeconds 180)) {
        Write-AdbRecoveryHint
        throw ("Phase 1 did not verify: persist.adb.tcp.port=5555 / TCP shell not working. " +
               "Make sure the Portal is connected to Wi-Fi (the TCP channel needs a wlan0 IP).")
    }
    Write-Ok "Phase 1 verified: TCP 5555 recovery channel is live."
}

# ---------------------------------------------------------------------------
# Phase 2 - install the real Google stack (no stub)
# ---------------------------------------------------------------------------
function Invoke-Phase2 {
    Write-Phase "Phase 2 - install the real Google stack (no stub)"
    Resolve-Serial
    if (-not (Wait-PortalReady -TimeoutSeconds 120)) {
        Write-AdbRecoveryHint
        throw "The Portal is not ready (ADB not connected, or still booting)."
    }

    # The Google stack is not signed by Facebook, so Meta's verifier would reject
    # these adb installs on a fresh device. Disable it before installing.
    Disable-AppVerifier

    # Where the stack APKs live: -PlayDir, then a bundled "stack" folder next to
    # this script, then Downloads\play. Prefer a folder that actually holds the
    # stack, so an empty "stack" folder can't shadow Downloads\play. A folder is
    # only needed for the files not given explicitly.
    $candidates = @()
    if ($PlayDir) { $candidates += $PlayDir }
    $candidates += (Join-Path $PSScriptRoot "stack")
    $candidates += "$env:USERPROFILE\Downloads\play"
    $stackDir = $candidates | Where-Object { (Get-NewestGms $_) } | Select-Object -First 1
    if (-not $stackDir) {
        $stackDir = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    }
    if ($stackDir) { Write-Host "stack:  $stackDir" }

    $gms      = if ($GmsApk)        { $GmsApk }        else { Get-NewestGms $stackDir }
    $gsf      = if ($GsfApk)        { $GsfApk }        else { Get-NewestFile $stackDir "com.google.android.gsf_*.apk" }
    $gsfLogin = if ($GsfLoginApk)   { $GsfLoginApk }   else { Get-NewestFile $stackDir "com.google.android.gsf.login_*.apk" }
    $vending  = if ($VendingBundle) { $VendingBundle } else { Get-NewestFile $stackDir "com.android.vending_*.apkm" }

    foreach ($pair in @(
        @{n="GMS";        p=$gms},
        @{n="GSF";        p=$gsf},
        @{n="GSF login";  p=$gsfLogin},
        @{n="Play Store"; p=$vending}
    )) {
        if (-not $pair.p -or -not (Test-Path -LiteralPath $pair.p)) {
            $where = if ($stackDir) { "in $stackDir" } else { "in the stack folder" }
            throw "Missing $($pair.n) APK. Put the Google stack files $where (or pass -GmsApk/-GsfApk/-GsfLoginApk/-VendingBundle)."
        }
        Write-Host ("{0,-11} {1}" -f $pair.n, (Split-Path $pair.p -Leaf))
    }

    Set-SetupScreenStep -Phase 2 -Key "framework" -State "active"
    # The stub's com.google.android.gsf.gservices authority collides with real GSF.
    if (Test-PackageInstalled "com.portal.gsfstub") {
        Write-Notice "Removing GSF stub (com.portal.gsfstub)"
        Invoke-Adb uninstall com.portal.gsfstub | Write-Host
    }

    # Order matters: GSF, then GSF login, then GMS, then the Play Store.
    # Skip anything already present (keeps re-runs fast and avoids the 266 MB push).
    if (Test-PackageInstalled "com.google.android.gsf") {
        Write-Host "com.google.android.gsf already installed; skipping"
    } else {
        Install-Apk $gsf "com.google.android.gsf"
    }
    if (Test-PackageInstalled "com.google.android.gsf.login") {
        Write-Host "com.google.android.gsf.login already installed; skipping"
    } else {
        Install-Apk $gsfLogin "com.google.android.gsf.login"
    }
    Set-SetupScreenStep -Phase 2 -Key "framework" -State "done"

    # GMS: install unless the Portal already holds a copy whose version is the same as
    # or newer than the stack's. Android refuses to downgrade a package, and Google
    # Play keeps GMS current on a Portal that already has it.
    Set-SetupScreenStep -Phase 2 -Key "services" -State "active"
    $wantGms = if ($gms -match "com\.google\.android\.gms_(\d+\.\d+\.\d+)") { $Matches[1] } else { "" }
    $haveGms = ""
    if (Test-PackageInstalled "com.google.android.gms") {
        $d = (Invoke-AdbQuiet shell dumpsys package com.google.android.gms).Output
        if ($d -match "versionName=([^\s]+)") { $haveGms = $Matches[1] }
    }
    if ($haveGms -and $wantGms -and (Test-VersionAtLeast $haveGms $wantGms)) {
        Write-Host "com.google.android.gms $haveGms already installed; skipping"
    } else {
        Install-Apk $gms "com.google.android.gms"
    }
    Set-SetupScreenStep -Phase 2 -Key "services" -State "done"

    Set-SetupScreenStep -Phase 2 -Key "exempt" -State "active"
    Enable-BatteryExemption "com.google.android.gms"
    Set-SetupScreenStep -Phase 2 -Key "exempt" -State "done"

    Set-SetupScreenStep -Phase 2 -Key "store" -State "active"
    if (Test-PackageInstalled "com.android.vending") {
        Write-Host "com.android.vending already installed; leaving it"
    } else {
        $splits = Join-Path $env:TEMP "vending_splits"
        Remove-Item $splits -Recurse -Force -ErrorAction SilentlyContinue
        $zip = Join-Path $env:TEMP "vending.zip"
        Copy-Item -LiteralPath $vending -Destination $zip -Force
        Expand-Archive -LiteralPath $zip -DestinationPath $splits -Force
        $parts = @(Join-Path $splits "base.apk")
        foreach ($name in @("split_config.arm64_v8a.apk", "split_config.en.apk")) {
            $fp = Join-Path $splits $name
            if (Test-Path -LiteralPath $fp) { $parts += $fp }
        }
        Write-Host "install-multiple com.android.vending  <- $($parts.Count) apk(s)"
        Invoke-Adb install-multiple @parts | Write-Host
    }
    Set-SetupScreenStep -Phase 2 -Key "store" -State "done"

    foreach ($pkg in @("com.google.android.gsf", "com.google.android.gsf.login", "com.google.android.gms", "com.android.vending")) {
        if (-not (Test-PackageInstalled $pkg)) { throw "Phase 2 did not verify: $pkg not installed" }
    }
    $ver = (Invoke-AdbQuiet shell dumpsys package com.google.android.gms).Output
    if ($ver -match "versionName=([^\s]+)") { Write-Host "GMS versionName=$($Matches[1])" }
    Write-Ok "Phase 2 verified: real Google stack installed (no stub)."

    # An app stays in Android's stopped state until it is opened, and a stopped app
    # never starts itself, so the Play Store is opened once here. That is what starts
    # Google Services and makes it write the database the Portal's ID comes from, which
    # phase 3's exploit run copies. A Portal upgraded from an earlier version can already
    # hold the store without ever having opened it, so this runs whether or not this run
    # installed the store.
    Set-SetupScreenStep -Phase 2 -Key "wake" -State "active"
    Start-PortalGoogleApps
    Set-SetupScreenStep -Phase 2 -Key "wake" -State "done"
}


# ---------------------------------------------------------------------------
# Phase 3 - grant the Google apps the signature|privileged permissions they need
# ---------------------------------------------------------------------------
function Invoke-Phase3 {
    Write-Phase "Phase 3 - grant the Google apps their signature|privileged permissions"
    Resolve-Serial

    $provisioner = Join-Path $ToolRoot "tools\provision_portal.py"
    if (-not (Test-Path $provisioner)) { throw "Provisioner not found: $provisioner" }

    # This launcher always uses the prebuilt payloads; the provisioner is passed
    # --skip-build below.
    Assert-BuildOutputs

    if (-not (Wait-PortalReady -TimeoutSeconds 120)) {
        Write-AdbRecoveryHint
        throw "The Portal is not ready (ADB not connected, or still booting)."
    }
    if (Test-RecoveryChannel) {
        Write-Ok "Recovery channel verified (persist.adb.tcp.port=5555, TCP shell works)."
    } else {
        Write-Notice "TCP 5555 recovery channel is NOT working; a boot loop would need a factory reset."
    }

    $fwsigs = (Invoke-AdbQuiet shell "dumpsys package android | grep -i 'past signatures'").Output
    if ($fwsigs -match "past signatures:\[.*flags: 4") {
        Write-Ok "Framework already has a PERMISSION-capable past signature; skipping Phase 3."
        # The permission fix is one of the runs that copies Google Services Framework's
        # database; offer to make the copy on its own when it is skipped.
        if ((Ask-PortalGsfIdCopy) -eq $false) { Show-PortalGsfIdByHand }
        return
    }

    $logDir = $script:LogDir
    Write-Host "Grant cert of: $GrantPackages"
    Write-Notice "This injects Google's cert as a PERMISSION-capable past signature of the framework, then reboots."

    Set-SetupScreenStep -Phase 3 -Key "grant" -State "active"
    $pyArgs = @($provisioner, "--serial", $script:Serial, "--permission-grants",
                "--permission-grant-packages", $GrantPackages,
                "--attempts", $Attempts, "--log-dir", $logDir)
    # Only the core-pattern route's helper can copy Google Services Framework's
    # database; the other route refuses the action, so it is asked for only there.
    if ((Get-PortalRootRoute) -eq "corepattern") { $pyArgs += "--gsf-id-dump" }
    $pyArgs += "--skip-build"
    # This run restarts the Portal too: the provisioner counts it down and puts the
    # checklist back after each restart. Phase 1 owns the five root-work steps, so
    # this one ticks none of them.
    if ($script:SetupScreenLive) { $pyArgs += @("--screen-package", $script:SetupScreenPackage) }

    $r = Invoke-Provisioner -PyArgs $pyArgs -LogDir $logDir
    if ($r.Code -ne 0) {
        Write-AdbRecoveryHint
        throw ("Provisioner failed: $($r.Error)  (exit $($r.Code); full output in $logDir\provisioner.log). " +
               "If the Portal is boot-looping, recover with: adb connect <ip>:5555 ; " +
               "`"$script:PythonExe`" `"$provisioner`" --serial <ip>:5555 --permission-grants-restore --skip-build")
    }
    Set-SetupScreenStep -Phase 3 -Key "grant" -State "done"

    Set-SetupScreenStep -Phase 3 -Key "check" -State "active"
    $script:PortalIp = $null
    if (-not (Wait-PortalReady -TimeoutSeconds 180)) {
        Write-AdbRecoveryHint
        throw "Phase 3 did not verify: the Portal did not come back after the exploit."
    }
    $boot = (Invoke-AdbQuiet shell getprop sys.boot_completed).Output
    if ($boot -ne "1") { throw "Phase 3 did not verify: sys.boot_completed=$boot" }
    Write-Host (Invoke-AdbQuiet shell "dumpsys package android | grep -i 'past signatures'").Output
    Set-SetupScreenStep -Phase 3 -Key "check" -State "done"
    Write-Ok "Phase 3 ran and the device booted. (Launching the Play Store and signing in are manual, after Phase 4.)"
}


# ---------------------------------------------------------------------------
# Phase 4 - let the Play Store install apps + verify Google Services
# ---------------------------------------------------------------------------
function Invoke-Phase4 {
    Write-Phase "Phase 4 - allow Play Store installs + verify Google Services"
    Resolve-Serial
    if (-not (Wait-PortalReady -TimeoutSeconds 120)) {
        Write-AdbRecoveryHint
        throw "The Portal is not ready (ADB not connected, or still booting)."
    }

    # Meta's FacebookAppVerifier rejects every app not signed by Facebook, so the
    # Play Store (and Aurora) cannot install anything until Android is told to
    # skip that check. (Phase 2 already did this for the stack installs.)
    Set-SetupScreenStep -Phase 4 -Key "allow" -State "active"
    Disable-AppVerifier
    if ((Invoke-AdbQuiet shell settings get global package_verifier_enable).Output -ne "0") {
        throw "could not disable the package verifier"
    }
    Set-SetupScreenStep -Phase 4 -Key "allow" -State "done"

    # Confirm the grant from Phase 3 still holds for the Google apps.
    Set-SetupScreenStep -Phase 4 -Key "check" -State "active"
    foreach ($pkg in @("com.google.android.gms", "com.android.vending")) {
        $d = (Invoke-AdbQuiet shell dumpsys package $pkg).Output
        if ($d -notmatch "MANAGE_USERS: granted=true") {
            throw "$pkg does not have MANAGE_USERS granted (run Phase 3 first)"
        }
        Write-Ok "$pkg MANAGE_USERS granted"
    }
    Set-SetupScreenStep -Phase 4 -Key "check" -State "done"

    Write-Ok "Phase 4 done: the Play Store can install apps and Google Services is privileged."
    Write-Host "Manual: in the Play Store, install Google Home / Photos / YouTube, then sign in through Photos."
}


# ---------------------------------------------------------------------------
# Phase 5 helpers - read APK signing certs
# ---------------------------------------------------------------------------
# Returns the cert (hex DER + sha256) that Android <Sdk> would use for <Apk>.
# Uses tools\ExtractApkCert.class with apksig (found or fetched by
# Bootstrap-Deps). The .java source is used only when the class is missing, and
# that path needs a JDK; the bundled Java is a JRE.
function Get-ApkSignerCert {
    param([string]$Apk, [int]$Sdk)
    $java = Get-JavaPath
    if (-not $java) { throw "Java is required to read APK signing certs." }
    $jar = Get-ApksigJar
    if (-not $jar) { throw "apksig is required to read APK signing certs." }
    $classDir = Join-Path $PSScriptRoot "tools"
    $class = Join-Path $classDir "ExtractApkCert.class"
    $src = Join-Path $classDir "ExtractApkCert.java"
    $hasClass = Test-Path -LiteralPath $class
    $hasSource = Test-Path -LiteralPath $src
    if (-not $hasClass -and -not $hasSource) {
        throw "The ExtractApkCert tool is missing from tools\."
    }
    # The committed class is what the bundled JRE can run. If you change the
    # source, rebuild the class as described in AGENTS.md.
    $runSource = -not $hasClass -and $hasSource
    if ($hasClass -and $hasSource -and
        ((Get-Item -LiteralPath $src).LastWriteTimeUtc - (Get-Item -LiteralPath $class).LastWriteTimeUtc).TotalMinutes -gt 1) {
        Write-Notice "ExtractApkCert.java is newer than ExtractApkCert.class; using the class. Rebuild it if you changed the source."
    }
    # java writes to stderr for warnings or a missing signer; under
    # $ErrorActionPreference=Stop that would throw before we can read the output.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        if ($runSource) {
            $out = @(& $java -cp $jar $src $Apk $Sdk 2>&1 | ForEach-Object { "$_" })
        } else {
            $out = @(& $java -cp "$jar;$classDir" ExtractApkCert $Apk $Sdk 2>&1 | ForEach-Object { "$_" })
        }
    } finally { $ErrorActionPreference = $prev }
    $hex = ($out | Where-Object { $_ -match '^DER=([0-9a-fA-F]+)' } | ForEach-Object { $Matches[1] } | Select-Object -First 1)
    $sha = ($out | Where-Object { $_ -match '^SHA256=([0-9a-fA-F]+)' } | ForEach-Object { $Matches[1] } | Select-Object -First 1)
    if (-not $hex) { throw "Could not extract a signing cert from $Apk`n$($out | Out-String)" }
    return [pscustomobject]@{ Hex = $hex.Trim(); Sha256 = $sha.Trim() }
}

# android.content.pm.Signature.hashCode() == java.util.Arrays.hashCode(byte[]) (32-bit).
# AOSP prints this with Integer.toHexString(), which is NOT zero-padded, so the
# value here is unpadded too (to match the "past signatures:[...]" text dumpsys emits).
function Get-SignatureHashCode {
    param([string]$Hex)
    $h = [uint32]1
    for ($i = 0; $i -lt $Hex.Length; $i += 2) {
        $b = [Convert]::ToByte($Hex.Substring($i, 2), 16)
        $sx = if ($b -gt 127) { $b - 256 } else { [int]$b }
        $h = [uint32]((31 * [int64]$h + $sx) -band [int64][uint32]::MaxValue)
    }
    return ('{0:x}' -f $h)
}

# Find (or download) a genuine com.facebook.orca APK. Returns an object with the
# base APK (used to read its signing cert) and every install part (a split
# bundle is more than one APK).
function Get-MessengerApk {
    if ($MessengerApk) {
        if (-not (Test-Path -LiteralPath $MessengerApk)) { throw "-MessengerApk not found: $MessengerApk" }
        return [pscustomobject]@{ Base = $MessengerApk; Parts = @($MessengerApk) }
    }
    $hit = Get-NewestFile $MessengerDir "com.facebook.orca*.apk"
    if ($hit) { return [pscustomobject]@{ Base = $hit; Parts = @($hit) } }
    $hitXapk = Get-ChildItem $MessengerDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like "com.facebook.orca*.xapk" } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($hitXapk) { return (Expand-MessengerXapk $hitXapk.FullName) }
    $apkeep = Join-Path $PSScriptRoot "messenger-patch\tools\apkeep.exe"
    if (Test-Path -LiteralPath $apkeep) {
        $dir = Join-Path $env:TEMP "portal-messenger-dl"
        Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Write-Notice "Downloading the newest Messenger via apkeep ..."
        & $apkeep -a "com.facebook.orca" -d apk-pure -o "acknowledge_dangers=true,arch=arm64-v8a" $dir | Out-Null
        $apk = Get-ChildItem $dir -Recurse -File -Filter "*.apk" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($apk) { return [pscustomobject]@{ Base = $apk.FullName; Parts = @($apk.FullName) } }
        $xapk = Get-ChildItem $dir -Recurse -File -Filter "*.xapk" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($xapk) { return (Expand-MessengerXapk $xapk.FullName) }
    }
    throw "No Messenger APK. Put a genuine com.facebook.orca APK in $MessengerDir, pass -MessengerApk <path>, or add messenger-patch\tools\apkeep.exe."
}

# Unpack an .xapk (a zip holding a base APK plus splits) and return its parts.
function Expand-MessengerXapk([string]$Xapk) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $u = Join-Path (Split-Path $Xapk -Parent) "unpacked"
    Remove-Item $u -Recurse -Force -ErrorAction SilentlyContinue
    [IO.Compression.ZipFile]::ExtractToDirectory($Xapk, $u)
    $parts = @(Get-ChildItem $u -Recurse -File -Filter "*.apk" | ForEach-Object { $_.FullName })
    if ($parts.Count -eq 0) { throw "The Messenger bundle contained no APKs: $Xapk" }
    $base = $parts | Where-Object { (Split-Path $_ -Leaf) -eq "base.apk" } | Select-Object -First 1
    if (-not $base) { $base = $parts[0] }
    return [pscustomobject]@{ Base = $base; Parts = $parts }
}

# The signature hashCode of the Messenger installed on the Portal: "" when it is not
# installed, the hashCode when it is, or $null when the package is installed but its
# signature could not be read. The old patch tool re-signed Messenger with a key of its
# own, so a Portal can still hold a copy whose hashCode is not the Messenger cert's.
function Get-InstalledMessengerHash {
    if (-not (Test-PackageInstalled "com.facebook.orca")) { return "" }
    $d = (Invoke-AdbQuiet shell dumpsys package com.facebook.orca).Output
    if ($d -match 'signatures:\[([0-9a-fA-F]+)') { return $Matches[1] }
    return $null
}

# ---------------------------------------------------------------------------
# Phase 5 - install the genuine Messenger with no rename/re-sign workaround
# ---------------------------------------------------------------------------

# Facebook's Android app-signing certificate for com.facebook.orca (Messenger).
# Issued 2009, valid to 2050, identical across versions and never rotated, so it
# is treated as a constant: it lets the patch run without fetching the APK.  If
# the APK we later fetch is ever signed by a different cert, Phase 5 notices and
# re-applies the patch with the real one.
$script:MessengerCertHex = "30820268308201d102044a9c4610300d06092a864886f70d0101040500307a310b3009060355040613025553310b3009060355040813024341311230100603550407130950616c6f20416c746f31183016060355040a130f46616365626f6f6b204d6f62696c653111300f060355040b130846616365626f6f6b311d301b0603550403131446616365626f6f6b20436f72706f726174696f6e3020170d3039303833313231353231365a180f32303530303932353231353231365a307a310b3009060355040613025553310b3009060355040813024341311230100603550407130950616c6f20416c746f31183016060355040a130f46616365626f6f6b204d6f62696c653111300f060355040b130846616365626f6f6b311d301b0603550403131446616365626f6f6b20436f72706f726174696f6e30819f300d06092a864886f70d010101050003818d0030818902818100c207d51df8eb8c97d93ba0c8c1002c928fab00dc1b42fca5e66e99cc3023ed2d214d822bc59e8e35ddcf5f44c7ae8ade50d7e0c434f500e6c131f4a2834f987fc46406115de2018ebbb0d5a3c261bd97581ccfef76afc7135a6d59e8855ecd7eacc8f8737e794c60a761c536b72b11fac8e603f5da1a2d54aa103b8a13c0dbc10203010001300d06092a864886f70d0101040500038181005ee9be8bcbb250648d3b741290a82a1c9dc2e76a0af2f2228f1d9f9c4007529c446a70175c5a900d5141812866db46be6559e2141616483998211f4a673149fb2232a10d247663b26a9031e15f84bc1c74d141ff98a02d76f85b2c8ab2571b6469b232d8e768a7f7ca04f7abe4a775615916c07940656b58717457b42bd928a2"

# Inject presence's own cert (first) plus $ClientCertHex into presence's past
# signatures, then reboot.  Returns the presence (host) signing-cert object.
function Set-PresenceMessengerTrust {
    param([Parameter(Mandatory)][string]$ClientCertHex)
    # This run uses the prebuilt exploit payloads before it starts the
    # provisioner. A device that is already patched never gets here.
    Assert-BuildOutputs
    $sdk = [int](Invoke-AdbQuiet shell getprop ro.build.version.sdk).Output
    $remote = (Invoke-AdbQuiet shell "ls /system/priv-app/aloha_presence_release/ | grep -i '\.apk'").Output.Trim()
    if (-not $remote) { throw "Could not locate the installed presence APK." }
    $local = Join-Path $env:TEMP "portal-presence.apk"
    Invoke-Adb pull "/system/priv-app/aloha_presence_release/$remote" $local | Out-Null
    $hostCert = Get-ApkSignerCert $local $sdk
    Write-Host "presence cert  sha256=$($hostCert.Sha256.Substring(0,16))... hashCode=$(Get-SignatureHashCode $hostCert.Hex)"

    $provisioner = Join-Path $ToolRoot "tools\provision_portal.py"
    if (-not (Test-Path $provisioner)) { throw "Provisioner not found: $provisioner" }
    $logDir = $script:LogDir
    Write-Notice "Injecting presence's own cert first, then the Messenger cert."
    $env:PORTAL_SKIP_CLEAN_BOOT = "1"
    $pyArgs = @($provisioner, "--serial", $script:Serial, "--permission-grants",
                "--permission-grant-host", "com.facebook.alohaservices.presence",
                "--permission-grant-packages", "com.facebook.alohaservices.presence",
                "--permission-grant-cert", "$($hostCert.Hex),$ClientCertHex",
                "--attempts", $Attempts, "--log-dir", $logDir)
    # Only the core-pattern route's helper can copy Google Services Framework's
    # database; the other route refuses the action, so it is asked for only there.
    if ((Get-PortalRootRoute) -eq "corepattern") { $pyArgs += "--gsf-id-dump" }
    $pyArgs += "--skip-build"
    # This patch restarts the Portal as well, so the provisioner counts it down and
    # puts the checklist back after each restart; the five root-work steps stay with
    # phase 1.
    if ($script:SetupScreenLive) { $pyArgs += @("--screen-package", $script:SetupScreenPackage) }
    try {
        $r = Invoke-Provisioner -PyArgs $pyArgs -LogDir $logDir
    } finally {
        Remove-Item Env:\PORTAL_SKIP_CLEAN_BOOT -ErrorAction SilentlyContinue
    }
    if ($r.Code -ne 0) {
        Write-AdbRecoveryHint
        throw "Provisioner failed: $($r.Error)  (exit $($r.Code); full output in $logDir\provisioner.log)"
    }
    $script:PortalIp = $null
    if (-not (Wait-PortalReady -TimeoutSeconds 180)) {
        Write-AdbRecoveryHint
        throw "The Portal did not come back after the Messenger patch."
    }
    return $hostCert
}

function Invoke-Phase5 {
    Write-Phase "Phase 5 - genuine Messenger (no rename/re-sign workaround)"
    Resolve-Serial

    if (-not (Wait-PortalReady -TimeoutSeconds 120)) {
        Write-AdbRecoveryHint
        throw "The Portal is not ready (ADB not connected, or still booting)."
    }

    $knownHash = Get-SignatureHashCode $script:MessengerCertHex
    Write-Host "Messenger cert (known) hashCode=$knownHash"

    # Apply the patch (unless presence already trusts the cert).  presence's OWN
    # cert goes first (so its identity is unchanged and every other Facebook app
    # still trusts it), then the Messenger cert (so Android's duplicate-permission
    # check accepts the install).  This runs regardless of the install answer below.
    Set-SetupScreenStep -Phase 5 -Key "fix" -State "active"
    $presenceSigs = (Invoke-AdbQuiet shell "dumpsys package com.facebook.alohaservices.presence | grep -i 'past signatures'").Output
    if ($presenceSigs -match [regex]::Escape($knownHash)) {
        Write-Ok "presence already trusts the Messenger cert; skipping the injection."
        # The Messenger patch is the other run that copies Google Services Framework's
        # database; offer to make the copy on its own when it is skipped.
        if ((Ask-PortalGsfIdCopy) -eq $false) { Show-PortalGsfIdByHand }
    } else {
        $null = Set-PresenceMessengerTrust -ClientCertHex $script:MessengerCertHex
    }
    Set-SetupScreenStep -Phase 5 -Key "fix" -State "done"

    # The patch is in place.  Whether to install Messenger itself is the user's
    # call; declining skips only the install, not the patch.
    Write-Host ""
    Write-Host "The Messenger patch is installed.  Do you want to install the latest Facebook Messenger now?"
    $doInstall = Read-YesNo `
        -Prompt "Type [Y] to install Facebook Messenger on the Portal now or [N] to skip this step." `
        -Invalid "Invalid key, please type [Y] to install Facebook Messenger on the Portal now or [N] to skip this step."
    if (-not $doInstall) {
        # A Play Store install faces the same signature check, so what the Portal
        # already holds decides whether the Play Store can replace Messenger; a
        # signature that could not be read is reported as unknown, not guessed at.
        $installedHash = Get-InstalledMessengerHash
        if ($null -eq $installedHash) {
            Write-Notice "The signature of the Messenger already on the Portal could not be read, so this script cannot tell whether the Play Store can replace it."
            Write-Notice "If the Portal holds the older patched copy, the Play Store cannot install the genuine Messenger over it; run this script again and answer [Y], or remove it on the Portal."
            Write-Ok "Skipping the Messenger install.  The patch is applied either way."
        } elseif ($installedHash -and $installedHash -ne $knownHash) {
            Write-Notice "The Messenger on the Portal is not the genuine Facebook-signed copy; the Play Store cannot install the genuine Messenger over it, because their signing keys are different."
            Write-Notice "To install the genuine Messenger, remove the old copy first: run this script again and answer [Y], or remove it on the Portal."
            Write-Ok "Skipping the Messenger install.  The patch is applied either way."
        } else {
            Write-Ok "Skipping the Messenger install.  The patch is applied, so you can install Messenger from the Play Store any time."
        }
        Set-SetupScreenStep -Phase 5 -Key "install" -State "skipped"
        return
    }

    Set-SetupScreenStep -Phase 5 -Key "install" -State "active"
    # Fetch the actual APK, then make sure it is signed by the cert we trusted.
    # If it is not, re-apply the patch with its real cert before installing.
    $mp = Get-MessengerApk
    $apk = $mp.Base
    Write-Host "Messenger APK: $(Split-Path $apk -Leaf)"
    $sdk = [int](Invoke-AdbQuiet shell getprop ro.build.version.sdk).Output
    $client = Get-ApkSignerCert $apk $sdk
    $clientHash = Get-SignatureHashCode $client.Hex
    Write-Host "Messenger cert sha256=$($client.Sha256.Substring(0,16))... hashCode=$clientHash"
    if ($clientHash -ne $knownHash) {
        Write-Notice "The fetched Messenger is signed by a different certificate ($clientHash); re-applying the patch."
        $null = Set-PresenceMessengerTrust -ClientCertHex $client.Hex
    }

    # Meta's verifier rejects non-Facebook-signed apps; keep it off for installs.
    Disable-AppVerifier

    $parts = @($mp.Parts)
    if ($parts.Count -gt 1) {
        Write-Host "install-multiple -r  ($($parts.Count) apks)"
        $r = Invoke-AdbQuiet install-multiple -r @parts
    } else {
        Write-Host "install -r $(Split-Path $apk -Leaf)"
        $r = Invoke-AdbQuiet install -r $apk
    }
    # Android will not replace a Messenger signed with a different key, and the failure
    # says only that the signatures differ. The installed copy's signature is read first,
    # so only a copy that is not Facebook-signed is offered for removal; a genuine copy
    # is left alone, and the unfamiliar APK is reported instead.
    if ($r.Code -ne 0 -or $r.Output -notmatch 'Success') {
        if ($r.Output -notmatch 'signatures do not match') { throw "Messenger install failed:`n$($r.Output)" }
        $installedHash = Get-InstalledMessengerHash
        if (-not $installedHash) {
            throw "Messenger install failed: this script could not identify the Messenger already on the Portal (it is not listed as installed, or its signature could not be read), so it will not remove anything.`n$($r.Output)"
        }
        if ($installedHash -eq $knownHash) {
            throw "Messenger install failed: the Messenger already on the Portal is the genuine Facebook-signed copy, so this script will not remove it. The APK to install is signed with a different certificate ($clientHash).`n$($r.Output)"
        }
        Write-Notice "Android refused the install because the Messenger already on the Portal is signed with a different key."
        $removeOld = Read-YesNo `
            -Prompt "Type [Y] to remove the installed Messenger and install the genuine one, or [N] to leave it as it is.  Removing it signs you out of Messenger and clears its settings, and the genuine Messenger cannot go in while it is there." `
            -Invalid "Invalid key, please type [Y] to remove the installed Messenger and install the genuine one, or [N] to leave it as it is."
        if (-not $removeOld) {
            Write-Notice "The Messenger on the Portal is left as it is, with the patch applied."
            Write-Notice "The Play Store cannot install the genuine Messenger over it, because their signing keys are different."
            Set-SetupScreenStep -Phase 5 -Key "install" -State "skipped"
            return
        }
        Write-Notice "Removing the old copy, then installing the genuine Messenger."
        Invoke-Adb uninstall com.facebook.orca | Write-Host
        if ($parts.Count -gt 1) {
            $r = Invoke-AdbQuiet install-multiple @parts
        } else {
            $r = Invoke-AdbQuiet install $apk
        }
    }
    if ($r.Code -ne 0 -or $r.Output -notmatch 'Success') { throw "Messenger install failed:`n$($r.Output)" }
    if (-not (Test-PackageInstalled "com.facebook.orca")) { throw "com.facebook.orca is not present after install" }
    $d = (Invoke-AdbQuiet shell "dumpsys package com.facebook.orca").Output
    if ($d -match "versionName=([^\s]+)") { Write-Host "Messenger versionName=$($Matches[1])" }
    Set-SetupScreenStep -Phase 5 -Key "install" -State "done"
    Write-Ok "Phase 5 verified: genuine Messenger installed (no rename/re-sign)."
}


# ---------------------------------------------------------------------------
# Phase 6 and 7 helpers - the on-device DNS guard (Meta's OTA updates)
# ---------------------------------------------------------------------------
$script:DnsGuardPackage = "dev.portal.dnsguard"
$script:PrivateDnsStateFile = "$env:LOCALAPPDATA\OpenPortal\private-dns.json"

# What the OTA guard is doing after phases 6 and 7, so the closing summary can
# say what the Portal really is doing: $null when neither phase ran, otherwise
# $true while Meta's updates are blocked and $false while they are not.
$script:OtaGuardBlocked = $null

# Set true only where phase 7 checks for itself that the guard is off, so the closing
# summary can tell a run that turned the guard off from one where the user chose to
# leave it as it was.
$script:OtaGuardOff = $false

# True when the user declined the OTA guard before the phases ran, so phase 6 has
# nothing to check.
$script:OtaGuardDeclined = $false

# Set by phase 7 to whether the Portal still could not resolve the update name after
# the guard was turned off, so the closing summary does not claim the updates can
# reach it when something else is keeping them away.
$script:OtaNameUnresolved = $false

# True when the Portal cannot resolve the name Meta's updates come from.
function Test-OtaNameBlocked {
    $out = (Invoke-AdbQuiet shell "ping -c 1 -W 2 graph.facebook.com").Output
    return [bool]($out -match '(?i)unknown host')
}

# True when the guard is set up and blocking the way Phase 6 leaves it: process
# running, tunnel up, Private DNS off, the guard set as the always-on VPN app, and
# the update name not resolving.
function Test-OtaGuardBlocking {
    if (-not (Test-DnsGuardRunning)) { return $false }
    if (-not (Test-DnsGuardTunnel)) { return $false }
    if ((Invoke-AdbQuiet shell settings get global private_dns_mode).Output -ne "off") { return $false }
    if ((Invoke-AdbQuiet shell settings get secure always_on_vpn_app).Output -ne $script:DnsGuardPackage) { return $false }
    return (Test-OtaNameBlocked)
}

# Start the guard in block mode and wait for it to come up. The first start needs
# the one-time VPN consent, so the Portal shows a system dialog: tap it here when
# it can be found, and tell the user when it cannot.
function Start-DnsGuardBlocking {
    param([int]$TimeoutSeconds = 120)
    $null = Invoke-AdbQuiet shell "am start -n dev.portal.dnsguard/.MainActivity --es mode block --ez start true"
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

# The settings snapshot Phase 6 saved, or $null when there is none. The snapshot
# holds the always-on VPN app as well as Private DNS, because the guard takes that
# setting over too. A snapshot written before the always-on VPN was recorded has no
# field for it, which reads back as nothing to put back.
function Read-PrivateDnsState {
    if (-not (Test-Path -LiteralPath $script:PrivateDnsStateFile)) { return $null }
    try { return (Get-Content -LiteralPath $script:PrivateDnsStateFile -Raw | ConvertFrom-Json) } catch { return $null }
}

function Save-PrivateDnsState {
    param([string]$Mode, [string]$Specifier, [string]$AlwaysOnVpnApp = "",
          [string]$CreatedAt = "", [switch]$Restored)
    if (-not $CreatedAt) { $CreatedAt = (Get-Date -Format o) }
    New-Item -ItemType Directory -Force -Path (Split-Path $script:PrivateDnsStateFile -Parent) | Out-Null
    $state = [ordered]@{
        schema            = 2
        created_at        = $CreatedAt
        mode              = $Mode
        specifier         = $Specifier
        always_on_vpn_app = $AlwaysOnVpnApp
        restored          = [bool]$Restored
    }
    $json = ($state | ConvertTo-Json) + [Environment]::NewLine
    [IO.File]::WriteAllText($script:PrivateDnsStateFile, $json, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "Private DNS and always-on VPN settings saved: $script:PrivateDnsStateFile"
}


# The five things that have to hold for the guard to count as blocking. Both the
# setup and the later check report the same way, with their own label in the message.
function Assert-OtaGuardBlocking {
    param([string]$Where)
    $mode = (Invoke-AdbQuiet shell settings get global private_dns_mode).Output
    $alwaysOn = (Invoke-AdbQuiet shell settings get secure always_on_vpn_app).Output
    if (-not (Test-DnsGuardRunning)) { throw "$Where did not verify: the DNS guard's process is not running." }
    if (-not (Test-DnsGuardTunnel)) { throw "$Where did not verify: tun0 is missing, so the guard's VPN is not up." }
    if ($mode -ne "off") { throw "$Where did not verify: private_dns_mode=$mode (expected off)." }
    if ($alwaysOn -ne $script:DnsGuardPackage) { throw "$Where did not verify: always_on_vpn_app=$alwaysOn (expected $script:DnsGuardPackage)." }
    if (-not (Test-OtaNameBlocked)) {
        throw ("$Where did not verify: the Portal still resolves graph.facebook.com, so Meta's updates are not blocked. " +
               "The guard's screen on the Portal must read 'Blocking Meta updates', and Private DNS must be off.")
    }
    Write-Host "OTA_GUARD_OK guard=running tun0=up private_dns_mode=off always_on_vpn_app=$alwaysOn graph.facebook.com=blocked"
}


# ---------------------------------------------------------------------------
# The OTA guard - asked about and set up before the phases run
# ---------------------------------------------------------------------------
# The guard is set up before phase 1, so every phase that uses the exploit runs with
# Meta's updates already blocked. Phase 6 itself only checks it is still blocking.
function Invoke-OtaGuardSetup {
    Write-Phase "Blocking Meta's OTA updates first (on-device DNS guard)"
    Resolve-Serial
    if (-not (Wait-PortalReady -TimeoutSeconds 120)) {
        Write-AdbRecoveryHint
        throw "The Portal is not ready (ADB not connected, or still booting)."
    }

    Write-Host ""
    Write-Host "The Portal checks with Meta for firmware updates, and a firmware update can undo the exploit."
    Write-Host "The DNS guard blocks the update names on the Portal itself, so nothing else has to stay switched on."
    $doBlock = Read-YesNo `
        -Prompt "Do you want to block Meta's OTA updates with the on-device DNS guard?  Type [Y] to block them now or [N] to leave the updates alone." `
        -Invalid "Invalid key, please type [Y] to block Meta's OTA updates now or [N] to leave the updates alone."
    if (-not $doBlock) {
        $script:OtaGuardDeclined = $true
        Settle-SetupScreenPhase 6 -Skipped
        if (Test-OtaGuardBlocking) {
            Write-Ok "You chose not to change the OTA guard.  It is still blocking Meta's updates."
            $script:OtaGuardBlocked = $true
        } else {
            Write-Ok "Skipping the OTA guard.  Meta's OTA updates are not fully blocked."
            $script:OtaGuardBlocked = $false
        }
        return
    }

    $mode = (Invoke-AdbQuiet shell settings get global private_dns_mode).Output
    $alwaysOn = (Invoke-AdbQuiet shell settings get secure always_on_vpn_app).Output
    if (Test-OtaGuardBlocking) {
        Write-Ok "The OTA guard is already enabled (guard running, tun0 up, private_dns_mode=off, always-on VPN set, graph.facebook.com blocked); skipping."
        Settle-SetupScreenPhase 6
        $script:OtaGuardBlocked = $true
        return
    }

    Set-SetupScreenStep -Phase 6 -Key "install" -State "active"
    $apk = Join-Path $ToolRoot "dns-guard\build\portal-dnsguard.apk"
    if (-not (Test-Path -LiteralPath $apk)) {
        throw "Missing the DNS guard APK: $apk  (build it with the dns-guard Makefile on a Linux build host, or restore it from the release bundle.)"
    }

    # The guard is not signed by Facebook, so Meta's verifier would reject this
    # install (Phases 2, 4 and 5 already turn it off).
    Disable-AppVerifier
    Install-Apk $apk $script:DnsGuardPackage
    Set-SetupScreenStep -Phase 6 -Key "install" -State "done"

    Set-SetupScreenStep -Phase 6 -Key "enable" -State "active"
    # Save the settings the guard takes over before changing them, so Phase 7 can put
    # them back. A snapshot that was saved but not yet restored is never overwritten.
    $saved = Read-PrivateDnsState
    if (-not $saved -or $saved.restored) {
        $specifier = (Invoke-AdbQuiet shell settings get global private_dns_specifier).Output
        # The guard is about to become the always-on VPN app. What that setting held
        # before is kept so Phase 7 can put it back; an unset setting, and the guard's
        # own package name, are both recorded as nothing to put back.
        $vpnBefore = if (-not $alwaysOn -or $alwaysOn -eq "null" -or $alwaysOn -eq $script:DnsGuardPackage) { "" } else { $alwaysOn }
        Save-PrivateDnsState -Mode $mode -Specifier $specifier -AlwaysOnVpnApp $vpnBefore
        if ($vpnBefore) {
            Write-Notice "The Portal's always-on VPN app was $vpnBefore; it is saved and will be put back when the guard is turned off."
        }
    }

    # The guard's own answers are bypassed while Private DNS is strict, which its
    # screen warns about.
    if ($mode -ne "off") {
        Write-Host "turning Private DNS off (was $mode)"
        Invoke-Adb shell settings put global private_dns_mode off | Out-Null
    }

    Write-Notice "Starting the DNS guard in block mode."
    if (-not (Start-DnsGuardBlocking -TimeoutSeconds 120)) {
        throw ("The DNS guard did not come up within 120 seconds (no process, or no tun0). " +
               "Run this script again; if the Portal asks whether to let the guard connect, tap Allow on it.")
    }

    Write-Host "always_on_vpn_app = $script:DnsGuardPackage"
    Invoke-Adb shell settings put secure always_on_vpn_app $script:DnsGuardPackage | Out-Null
    Set-SetupScreenStep -Phase 6 -Key "enable" -State "done"

    Set-SetupScreenStep -Phase 6 -Key "check" -State "active"
    Assert-OtaGuardBlocking "The OTA guard"
    Set-SetupScreenStep -Phase 6 -Key "check" -State "done"
    # Leave the guard's status screen so the Portal returns to its home screen; the service keeps running.
    Invoke-AdbQuiet shell input keyevent KEYCODE_HOME | Out-Null
    Settle-SetupScreenPhase 6
    $script:OtaGuardBlocked = $true
    Write-Ok "The OTA guard is on: Meta's OTA updates are blocked on the Portal."
}


# ---------------------------------------------------------------------------
# Phase 6 - check Meta's OTA updates are still blocked
# ---------------------------------------------------------------------------
function Invoke-Phase6 {
    Write-Phase "Phase 6 - block Meta's OTA updates (on-device DNS guard)"
    Resolve-Serial
    if (-not (Wait-PortalReady -TimeoutSeconds 120)) {
        Write-AdbRecoveryHint
        throw "The Portal is not ready (ADB not connected, or still booting)."
    }
    if ($script:OtaGuardDeclined) {
        Write-Ok "You chose not to block Meta's OTA updates, so there is nothing to check here."
        return
    }

    # The guard was set up before the phases ran, so this pass only checks it is still
    # blocking after everything the earlier phases did.
    Assert-OtaGuardBlocking "Phase 6"
    # Leave the guard's status screen so the Portal returns to its home screen; the service keeps running.
    Invoke-AdbQuiet shell input keyevent KEYCODE_HOME | Out-Null
    $script:OtaGuardBlocked = $true
    Write-Ok "Phase 6 verified: Meta's OTA updates are blocked on the Portal."
}


# ---------------------------------------------------------------------------
# Phase 7 - allow Meta's OTA updates again (turn the guard off)
# ---------------------------------------------------------------------------
function Invoke-Phase7 {
    Write-Phase "Phase 7 - allow Meta's OTA updates again (turn the guard off)"
    Resolve-Serial
    if (-not (Wait-PortalReady -TimeoutSeconds 120)) {
        Write-AdbRecoveryHint
        throw "The Portal is not ready (ADB not connected, or still booting)."
    }

    Write-Host ""
    Write-Host "This stops the on-device DNS guard and puts back the settings Phase 6 saved."
    $doAllow = Read-YesNo `
        -Prompt "Do you want to allow Meta's OTA updates again by turning the DNS guard off?  Type [Y] to turn the guard off now or [N] to keep blocking the updates." `
        -Invalid "Invalid key, please type [Y] to turn the DNS guard off now or [N] to keep blocking the updates."
    if (-not $doAllow) {
        if (Test-OtaGuardBlocking) {
            Write-Ok "Skipping.  Meta's OTA updates stay blocked by the DNS guard."
            $script:OtaGuardBlocked = $true
        } else {
            Write-Ok "Skipping.  Meta's OTA updates are not fully blocked by the DNS guard."
            $script:OtaGuardBlocked = $false
        }
        Set-SetupScreenStep -Phase 7 -Key "allow" -State "skipped"
        return
    }

    $alwaysOn = (Invoke-AdbQuiet shell settings get secure always_on_vpn_app).Output
    # A Private DNS setting Phase 6 saved but never put back is still waiting, so the
    # guard already being off does not make the whole phase skippable.
    $saved = Read-PrivateDnsState
    $snapshotPending = [bool]($saved -and -not $saved.restored)
    # Whether the guard is off is not read from its effects: the update name not
    # resolving has other causes (no Wi-Fi, the network's own filtering), and the
    # guard's tunnel can be down while its app is still set to block. The app itself
    # is the only thing that knows, and the run cannot read what it holds, so it is
    # asked to stop whenever it is installed: that writes its own allow mode, which
    # is also what keeps its boot receiver from putting the block back.
    $guardInstalled = Test-PackageInstalled $script:DnsGuardPackage
    if (-not $guardInstalled -and -not $snapshotPending -and $alwaysOn -ne $script:DnsGuardPackage) {
        Write-Ok "The OTA guard is already off (the guard app is not installed, no always-on VPN for it, and nothing to put back); skipping."
        $script:OtaGuardBlocked = $false
        $script:OtaGuardOff = $true
        return
    }

    if ($guardInstalled) {
        # The guard's own stop path: stopping the service from here would leave the
        # VPN running, so the app is asked to stop it.
        Write-Notice "Stopping the DNS guard."
        $null = Invoke-AdbQuiet shell "am start -n dev.portal.dnsguard/.MainActivity --es mode allow --ez stop true"
        $deadline = (Get-Date).AddSeconds(60)
        while ((Test-DnsGuardTunnel) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 3 }
        if (Test-DnsGuardTunnel) { throw "Phase 7 did not verify: the guard's tun0 is still up 60 seconds after the stop." }
    }

    # The always-on VPN setting is the guard's only while it names the guard. Another
    # app's setting is left alone, and the value the guard took over is put back.
    $vpnRestore = ""
    if ($saved -and $saved.PSObject.Properties["always_on_vpn_app"]) {
        $vpnRestore = "$($saved.always_on_vpn_app)"
        if ($vpnRestore -eq "null" -or $vpnRestore -eq $script:DnsGuardPackage) { $vpnRestore = "" }
    }
    if ($alwaysOn -eq $script:DnsGuardPackage) {
        if ($vpnRestore) {
            Write-Host "always_on_vpn_app = $vpnRestore  (the setting the guard took over)"
            Invoke-Adb shell settings put secure always_on_vpn_app $vpnRestore | Out-Null
        } else {
            Invoke-Adb shell settings delete secure always_on_vpn_app | Out-Null
        }
    } elseif ($alwaysOn -and $alwaysOn -ne "null") {
        Write-Host "always_on_vpn_app = $alwaysOn names another app; leaving it alone."
    }

    # Private DNS is only changed when this run holds a snapshot of it. A setting no
    # snapshot covers is left as the Portal has it: this run never saved it, so it is
    # not this run's to change. The Portal prints 'null' for a setting it holds no
    # value for, and the platform knows only off, opportunistic and hostname, so a
    # value that was not there is put back by removing the setting instead of writing
    # a mode of our own.
    $wantMode = ""
    if ($saved) {
        if ($saved.mode -and $saved.mode -ne "null") {
            $wantMode = $saved.mode
            Write-Host "private_dns_mode = $wantMode"
            Invoke-Adb shell settings put global private_dns_mode $wantMode | Out-Null
        } else {
            Write-Notice "Phase 6 found no Private DNS mode, so the setting is removed again."
            Invoke-Adb shell settings delete global private_dns_mode | Out-Null
        }
        if ($saved.specifier -and $saved.specifier -ne "null") {
            Write-Host "private_dns_specifier = $($saved.specifier)"
            Invoke-Adb shell settings put global private_dns_specifier $saved.specifier | Out-Null
        }
    } else {
        Write-Notice ("No saved Private DNS setting was found, so the Portal's Private DNS setting is left " +
                      "alone. Choose one on the Portal under Settings -> Network -> Private DNS if you want it changed.")
    }

    $mode = (Invoke-AdbQuiet shell settings get global private_dns_mode).Output
    $alwaysOn = (Invoke-AdbQuiet shell settings get secure always_on_vpn_app).Output
    if (Test-DnsGuardTunnel) { throw "Phase 7 did not verify: the guard's tun0 is still up." }
    if ($alwaysOn -eq $script:DnsGuardPackage) { throw "Phase 7 did not verify: always_on_vpn_app=$alwaysOn still names the guard." }
    if ($saved) {
        $wantText = if ($wantMode) { $wantMode } else { "null" }
        if ($mode -ne $wantText) { throw "Phase 7 did not verify: private_dns_mode=$mode (expected $wantText)." }
    }
    # The update name is not part of the guard's own state, so a Portal that still
    # cannot resolve it is reported rather than failed: the guard is off either way,
    # and the Portal's own network is what is left to check.
    $script:OtaNameUnresolved = Test-OtaNameBlocked
    if ($saved) { Save-PrivateDnsState -Mode $saved.mode -Specifier $saved.specifier -AlwaysOnVpnApp $vpnRestore -CreatedAt $saved.created_at -Restored }
    $modeText = if ($wantMode) { $mode } else { if ($saved) { "unset" } else { "untouched" } }
    $vpnText = if ($alwaysOn -and $alwaysOn -ne "null") { $alwaysOn } else { "cleared" }
    $nameText = if ($script:OtaNameUnresolved) { "unresolved" } else { "resolves" }
    Write-Host "OTA_GUARD_OFF tun0=gone always_on_vpn_app=$vpnText private_dns_mode=$modeText graph.facebook.com=$nameText"
    # Leave the guard's status screen so the Portal returns to its home screen.
    Invoke-AdbQuiet shell input keyevent KEYCODE_HOME | Out-Null
    $script:OtaGuardBlocked = $false
    $script:OtaGuardOff = $true
    if ($script:OtaNameUnresolved) {
        Write-Notice ("The DNS guard is off, but the Portal still cannot resolve graph.facebook.com. That is not " +
                      "the guard's doing: check the Portal's Wi-Fi, its Private DNS setting, or the network's own " +
                      "filtering. Meta's OTA updates cannot reach the Portal until it can resolve that name.")
    } else {
        Write-Ok "Phase 7 verified: the DNS guard is off, so Meta's OTA updates can reach the Portal again."
    }
}


# ---------------------------------------------------------------------------
# The Play Protect registration details
# ---------------------------------------------------------------------------
# True when the copy on the Portal can actually be pulled and read as a GSF ID. A
# non-empty copy can still be corrupt, made before Google Services wrote the ID, or
# unreadable, so its size alone does not make it usable.
function Test-PortalGsfIdCopy {
    return [bool](Get-PortalGsfId)
}

# The device's root route, asked of the provisioner, so the launcher can tell which
# actions the device supports: only the core-pattern route can copy Google Services
# Framework's database. Asked once and remembered.
function Get-PortalRootRoute {
    if ($script:PortalRootRoute) { return $script:PortalRootRoute }
    $provisioner = Join-Path $ToolRoot "tools\provision_portal.py"
    if (-not (Test-Path $provisioner)) { return $null }
    if (-not $script:PythonExe -or -not (Test-Path -LiteralPath $script:PythonExe)) {
        $script:PythonExe = Get-PythonPath
    }
    if (-not $script:PythonExe -or -not (Test-Path -LiteralPath $script:PythonExe)) {
        return $null
    }
    $logDir = $script:LogDir
    if (-not $logDir) {
        if ($LogRoot) { $logDir = Join-Path $LogRoot "root-route" }
        else { $logDir = Join-Path $env:TEMP "portal-root-route" }
        New-Item -ItemType Directory -Force -Path $logDir | Out-Null
    }
    $routeArgs = @($provisioner, "--serial", $script:Serial, "--print-root-route", "--log-dir", $logDir)
    # The provisioner writes its banner to stderr; under $ErrorActionPreference=Stop
    # that would throw before the route line is read.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = @(& $script:PythonExe @routeArgs 2>&1 |
            ForEach-Object { "$_" })
    } finally {
        $ErrorActionPreference = $prev
    }
    $line = $out | Where-Object { $_ -match '^ROOT_ROUTE=(\S+)' } | Select-Object -First 1
    if ($line) { $script:PortalRootRoute = $Matches[1] }
    return $script:PortalRootRoute
}

# The command that reads the ID by hand, printed when no copy is made. It runs the
# provisioner's dump-only run, pulls the copy back, and prints both forms of the ID.
function Get-PortalGsfIdCommand {
    $python = $script:PythonExe
    if (-not $python -or $python -eq "python" -or -not (Test-Path -LiteralPath $python)) {
        if (Get-Command Get-PythonPath -ErrorAction SilentlyContinue) {
            $resolved = Get-PythonPath
            if ($resolved) { $python = $resolved }
        }
    }
    if (-not $python) { $python = "python" }
    $provisioner = Join-Path $ToolRoot "tools\provision_portal.py"
    try { $provisioner = [IO.Path]::GetFullPath($provisioner) } catch { }
    $reader = Join-Path $PSScriptRoot "tools\gsf_id.py"
    $serial = if ($script:Serial) { $script:Serial } else { "<the Portal's serial>" }
    $command = "`"$python`" `"$reader`" --serial `"$serial`" --provisioner `"$provisioner`""
    if (Get-Command Get-AdbPath -ErrorAction SilentlyContinue) {
        $adbPath = Get-AdbPath
        if ($adbPath) { $command += " --adb `"$adbPath`"" }
    }
    return $command
}

# Ask before making the ID copy. A Portal provisioned before the launcher asked for
# the copy has none: the runs that make it (the permission fix and the Messenger
# patch) skip once their work is already done. The question is asked at most once per
# run, and only when the device has no copy yet and its route is known to make one.
# Returns $true when the user chose to run the exploit, $false when they declined, and
# $null when it was not asked (already asked, a copy exists, or the route is not
# confirmed to be the core-pattern route).
function Ask-PortalGsfIdCopy {
    param([switch]$ScreenRemoved)
    if ($script:GsfIdCopyAsked) { return $null }
    if (Test-PortalGsfIdCopy) { return $null }
    if ((Get-PortalRootRoute) -ne "corepattern") { return $null }
    $script:GsfIdCopyAsked = $true
    $question = (
        "You will need to register the device with Google in order for the Play " +
        "Store to continue to work long term.  The step that copies the ID needed " +
        "for this was skipped, either because you chose to skip it or because the " +
        "work it does was already completed in a previous run.  We can run the " +
        "process to extract the ID now, if you'd like.  The device will need to run " +
        "the exploit, which reboots it (possibly more than once); the ID will be " +
        "provided afterwards.  If you don't want to do this now, you can re-run " +
        "OpenPortal at any time to get the ID.  Would you like to run the exploit " +
        "to get the ID now? [Y] [N]"
    )
    if (-not (Read-YesNo `
        -Prompt $question `
        -Invalid "Invalid key, please type [Y] to run the exploit and get the ID now or [N] to skip it.")) {
        return $false
    }
    $provisioner = Join-Path $ToolRoot "tools\provision_portal.py"
    if (-not (Test-Path $provisioner)) {
        Write-Notice "The provisioner is not here, so the ID cannot be read now."
        return $true
    }
    if (-not $script:PythonExe -or -not (Test-Path -LiteralPath $script:PythonExe)) {
        $script:PythonExe = Get-PythonPath
    }
    Write-Notice "Running the exploit to copy Google Services Framework's database for the Portal's ID."
    $logRoot = if ($LogRoot) { $LogRoot } else { $env:TEMP }
    $logDir = Join-Path $logRoot ("gsf-id-" + (Get-Date -Format "yyyyMMdd-HHmmss"))
    New-Item -ItemType Directory -Force -Path $logDir | Out-Null
    $pyArgs = @($provisioner, "--serial", $script:Serial, "--gsf-id-dump",
                "--attempts", $Attempts, "--log-dir", $logDir)
    $pyArgs += "--skip-build"
    if ($script:SetupScreenLive -and -not $ScreenRemoved) {
        $pyArgs += @("--screen-package", $script:SetupScreenPackage)
    }
    $r = $null
    try { $r = Invoke-Provisioner -PyArgs $pyArgs -LogDir $logDir } catch { }
    if (-not $r -or $r.Code -ne 0) {
        Write-Notice "The run to copy the Portal's ID did not finish, so the ID is not available yet."
        Write-Notice "Its output is in $logDir\provisioner.log."
    } elseif (-not (Test-PortalGsfIdCopy)) {
        Write-Notice "The run finished, but the Portal's ID was not there to copy yet."
    }
    return $true
}

# The registration page and the command that reads the ID by hand, for a user who
# declined the copy at a skip point.
function Show-PortalGsfIdByHand {
    Write-Notice "Register the Portal at $($script:PlayProtectUrl)."
    Write-Notice "To read the ID by hand later, run:"
    Write-Host "  $(Get-PortalGsfIdCommand)"
}

# The page wants the device's GSF ID, which Google Services Framework keeps in its own
# database. The exploit's helper copies that database while it has root; this pulls the
# copy back and reads the ID out of it, in the hexadecimal form the page asks for and
# the decimal form the database holds. All of it is best effort: the closing box still
# shows the page when no ID could be read.
function Get-PortalGsfId {
    $dir = Join-Path $env:TEMP "portal-gsf-db"
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    # A database that keeps a write-ahead log holds its newest rows in the log, so the
    # log comes back too and is read under the name SQLite looks for beside the database.
    foreach ($suffix in @("", "-wal")) {
        $local = Join-Path $dir ("gservices.db" + $suffix)
        $r = Invoke-AdbQuiet pull "$($script:GsfDbRemote)$suffix" $local
        if ($r.Code -ne 0 -or -not (Test-Path -LiteralPath $local)) {
            Remove-Item -LiteralPath $local -Force -ErrorAction SilentlyContinue
        }
    }
    $database = Join-Path $dir "gservices.db"
    if (-not (Test-Path -LiteralPath $database)) { return $null }

    $reader = Join-Path $PSScriptRoot "tools\gsf_id.py"
    if (-not (Test-Path -LiteralPath $reader)) { return $null }
    # This runs after the run's own phases, so it must not fetch or install
    # anything: a run whose phases never needed Python has none to call. Use one
    # that is already here; without one the ID is not read here.
    if (-not $script:PythonExe -or -not (Test-Path -LiteralPath $script:PythonExe)) {
        $script:PythonExe = Get-PythonPath
    }
    if (-not $script:PythonExe -or -not (Test-Path -LiteralPath $script:PythonExe)) {
        return $null
    }
    # Python writes to stderr when the copy cannot be read; under
    # $ErrorActionPreference=Stop that would throw before the output is read.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = @(& $script:PythonExe $reader (Join-Path $dir "gservices.db") 2>&1 |
            ForEach-Object { "$_" })
    } finally {
        $ErrorActionPreference = $prev
    }
    $hex = $out | Where-Object { $_ -match '^hex=([0-9a-f]+)$' } |
        ForEach-Object { $Matches[1] } | Select-Object -First 1
    $decimal = $out | Where-Object { $_ -match '^decimal=(\d+)$' } |
        ForEach-Object { $Matches[1] } | Select-Object -First 1
    if (-not $hex -or -not $decimal) { return $null }
    return [pscustomobject]@{ Hex = $hex; Decimal = $decimal }
}

# The closing box: the page a Portal is registered on and the ID to paste there, with
# the offer to open the page so only the ID has to be copied. A run that never reached
# a copy point asks about making one here; a run that still has no ID says how to read
# it by hand.
function Show-PlayProtectRegistration {
    $id = Get-PortalGsfId
    if (-not $id) {
        $null = Ask-PortalGsfIdCopy -ScreenRemoved
        $id = Get-PortalGsfId
    }
    $lines = New-Object System.Collections.Generic.List[string]
    $null = $lines.Add("Make your Portal Play Protect certified")
    $null = $lines.Add("")
    $null = $lines.Add("Open this page in a browser:")
    $null = $lines.Add("  $($script:PlayProtectUrl)")
    $null = $lines.Add("")
    $null = $lines.Add("Sign in with the same Google account you use on the Portal.")
    if ($id) {
        $null = $lines.Add("Paste this ID and press Register:")
        $null = $lines.Add("")
        $null = $lines.Add("  $($id.Hex)")
        $null = $lines.Add("")
        $null = $lines.Add("If the page will not take that, it wants the same")
        $null = $lines.Add("number in decimal:")
        $null = $lines.Add("")
        $null = $lines.Add("  $($id.Decimal)")
        $null = $lines.Add("")
        $null = $lines.Add("Then open the Play Store on the Portal again; certification")
        $null = $lines.Add("can take a few minutes to show up.")
    } else {
        $null = $lines.Add("This run could not read the Portal's ID. Register the")
        $null = $lines.Add("Portal at $($script:PlayProtectUrl).")
        $null = $lines.Add("")
        $null = $lines.Add("If you have not opened the Play Store on the Portal yet,")
        $null = $lines.Add("open it once so Google Services writes the ID.")
        $null = $lines.Add("")
        $route = Get-PortalRootRoute
        if ($route -and $route -ne "corepattern") {
            $null = $lines.Add("This Portal's root route cannot copy the ID by itself,")
            $null = $lines.Add("so the ID has to be read on the Portal.")
        } else {
            $null = $lines.Add("Read the ID by hand with:")
            $null = $lines.Add("")
            $null = $lines.Add("  $(Get-PortalGsfIdCommand)")
            $null = $lines.Add("")
            $null = $lines.Add("Re-run OpenPortal and answer [Y] to the question to")
            $null = $lines.Add("try again.")
        }
    }
    Write-InfoBox $lines.ToArray()

    if (Read-YesNo `
        -Prompt "Open the registration page in your browser now?  Type [Y] to open it or [N] to skip." `
        -Invalid "Invalid key, please type [Y] to open the registration page or [N] to skip.") {
        Start-Process $script:PlayProtectUrl
    }
}


# ------------------------------- run ---------------------------------------
if (-not (Confirm-RiskWarning)) {
    Write-Host "`nExiting at your request. Nothing was changed." -ForegroundColor Yellow
    exit 0
}

# Phase catalogue, in order. Only the phases named in -Phases are run; the rest
# print a single "[Skipped]" line. needsBuild marks the phases that use the
# build outputs, so -Rebuild only reports requirements for those. deps names the
# host tools a phase needs beyond adb.
$PhaseCatalogue = @(
    @{ n = 1; label = "Phase 1 - root exploit + TCP 5555 recovery channel";                     needsBuild = $true;  deps = @("python");                                  run = { Invoke-Phase1 } },
    @{ n = 2; label = "Phase 2 - install the real Google stack (no stub)";                      needsBuild = $false; deps = @();                                           run = { Invoke-Phase2 } },
    @{ n = 3; label = "Phase 3 - grant the Google apps their signature|privileged permissions"; needsBuild = $true;  deps = @("python");                                  run = { Invoke-Phase3 } },
    @{ n = 4; label = "Phase 4 - allow Play Store installs + verify Google Services";           needsBuild = $false; deps = @();                                           run = { Invoke-Phase4 } },
    @{ n = 5; label = "Phase 5 - genuine Messenger (no rename/re-sign workaround)";             needsBuild = $true;  deps = @("python", "java", "apksig");                 run = { Invoke-Phase5 } },
    @{ n = 6; label = "Phase 6 - block Meta's OTA updates (on-device DNS guard)";               needsBuild = $false; deps = @();                                           run = { Invoke-Phase6 }; heading = "Blocking Meta's updates first" },
    @{ n = 7; label = "Phase 7 - allow Meta's OTA updates again (turn the guard off)";          needsBuild = $false; deps = @();                                           run = { Invoke-Phase7 } }
)
$KnownPhases = @($PhaseCatalogue | ForEach-Object { $_.n })
# The phases a plain run performs. Phase 7 is the opt-in way back out of the OTA
# guard, so it is not part of the default set.
$DefaultPhases = @(1, 2, 3, 4, 5, 6)

# What the Portal's screen shows for each phase: the phase's own item, named here,
# with its steps as the item's children when it names them. A named step carries the
# key its phase ticks it by.
$ScreenText = @{
    1 = @{ Item = "Getting root access"; Steps = (New-ExploitChecklistSteps) }
    2 = @{ Item = "Installing the Google stack"; Steps = @(
        @{ Key = "framework"; Text = "Install the Google framework"; Detail = "The framework and its account manager go in first." }
        @{ Key = "services";  Text = "Install Google Services";      Detail = "Google Services is the large one; this can take a few minutes." }
        @{ Key = "exempt";    Text = "Keep Google Services alive";   Detail = "The Portal is told not to shut Google Services down in the background." }
        @{ Key = "store";     Text = "Install the Play Store";       Detail = "The store goes in as a bundle of parts." }
        @{ Key = "wake";      Text = "Start Google Services";        Detail = "The Play Store opens once, so Google Services starts." }
    ) }
    3 = @{ Item = "Fixing the app permissions"; Steps = @(
        @{ Key = "grant"; Text = "Apply the permission fix";    Detail = "This uses the exploit and restarts the Portal." }
        @{ Key = "check"; Text = "Check it survived a restart"; Detail = "The Portal must come back with the fix still in place." }
    ) }
    4 = @{ Item = "Opening up the Play Store"; Steps = @(
        @{ Key = "allow"; Text = "Allow Play Store installs"; Detail = "This turns Meta's app verifier off." }
        @{ Key = "check"; Text = "Check Google services";     Detail = "Both Google apps must still hold their permission." }
    ) }
    5 = @{ Item = "Installing Messenger"; Steps = @(
        @{ Key = "fix";     Text = "Apply the Messenger fix"; Detail = "This uses the exploit, so the Portal may restart." }
        @{ Key = "install"; Text = "Install Messenger";       Detail = "You are asked first; installing takes a moment." }
    ) }
    6 = @{ Item = "Setting up the DNS guard"; Steps = @(
        @{ Key = "install"; Text = "Install the DNS guard"; Detail = "The guard is a small app on the Portal." }
        @{ Key = "enable";  Text = "Turn the block on";     Detail = "If the Portal asks to allow a VPN connection, tap Allow." }
        @{ Key = "check";   Text = "Check it is blocking";  Detail = "The Portal must stop resolving Meta's update name." }
    ) }
    7 = @{ Steps = @(
        @{ Key = "allow"; Text = "Allowing Meta's updates again"; Detail = "This step is quick." }
    ) }
}

$wanted = @{}
foreach ($tok in ($Phases -split ',')) {
    $t = $tok.Trim()
    if ($t -eq "") { continue }
    if ($t -notmatch '^\d+$') {
        Write-Bad "-Phases: '$t' is not a phase number. Known phases: $($KnownPhases -join ', ')"
        exit 1
    }
    $wanted[[int]$t] = $true
}
$unknown = @($wanted.Keys | Where-Object { $KnownPhases -notcontains $_ })
if ($unknown.Count -gt 0) {
    Write-Bad "-Phases: unknown phase(s): $($unknown -join ', '). Known phases: $($KnownPhases -join ', ')"
    exit 1
}

$selected = @($PhaseCatalogue | Where-Object { $wanted.ContainsKey($_.n) } | ForEach-Object { $_.n })
# Phases that never build must not be blocked by a missing toolchain.
$selectedBuilds = @($PhaseCatalogue | Where-Object { $wanted.ContainsKey($_.n) -and $_.needsBuild }).Count -gt 0
$selectedDeps = @($PhaseCatalogue | Where-Object { $wanted.ContainsKey($_.n) } | ForEach-Object { $_.deps } | Select-Object -Unique)
$script:SetupScreenSteps = New-SetupScreenSteps -Catalogue $PhaseCatalogue -Wanted $wanted -ScreenText $ScreenText
# The guard is set up before any phase runs, so its group leads the checklist.
if ($wanted.ContainsKey(6)) {
    $script:SetupScreenSteps = @(
        @($script:SetupScreenSteps | Where-Object { $_.Phase -eq 6 }) +
        @($script:SetupScreenSteps | Where-Object { $_.Phase -ne 6 })
    )
}
Write-Host "Meta Portal+ provisioning - phases: $($selected -join ',')" -ForegroundColor White

$ran = @()
$screenSettled = $false
try {
    if ($Rebuild -and $selectedBuilds) { Assert-RebuildToolchain }
    Bootstrap-Deps -Needs $selectedDeps
    Start-SetupScreen
    Start-SetupScreenHeartbeat
    # The OTA guard is asked about and set up here, before any phase runs, so the
    # phases that use the exploit work with Meta's updates already blocked. Its
    # checklist steps are ticked now, and phase 6 only checks them later.
    if ($wanted.ContainsKey(6)) {
        Invoke-OtaGuardSetup
    }
    foreach ($ph in $PhaseCatalogue) {
        if ($wanted.ContainsKey($ph.n)) {
            Start-SetupScreenPhase $ph.n
            Update-SetupScreen
            $null = New-LogDir
            if ($SimulateFailure) {
                throw "The run was asked to stop here, so the Portal's failure screen and its Exit button can be checked."
            }
            & $ph.run
            $ran += $ph.n
            Complete-SetupScreenPhase
            Update-SetupScreen
        } else {
            Write-Phase $ph.label
            Write-Host "[Skipped]" -ForegroundColor DarkGray
        }
    }
    $screenSettled = $true
}
catch {
    Write-Bad $_.Exception.Message
    Write-RunError $_.Exception.Message
    Show-SetupScreenFailure -ErrorText $_.Exception.Message
    $screenSettled = $true
    Write-Host "PORTAL_PROVISION_FAILED" -ForegroundColor Red
    exit 1
}
finally {
    Stop-SetupScreenHeartbeat
    # A run stopped with Ctrl+C never reaches the failure handler above, so the
    # Portal's screen is settled here instead of being left on the running step.
    if (-not $screenSettled) {
        Show-SetupScreenFailure -ErrorText "The run was stopped before it finished."
    }
}

Complete-SetupScreen
Write-Host "`nPORTAL_PROVISION_OK phases=$($ran -join ',')" -ForegroundColor Green
if (@($DefaultPhases | Where-Object { $ran -notcontains $_ }).Count -eq 0) {
    Write-DoneBox "Done!  Your Portal has been opened!"
    if ($script:OtaGuardBlocked -eq $true) {
        Write-Host "Meta's OTA updates are blocked. Run with -Phases 7 to allow them again." -ForegroundColor Green
    } elseif ($ran -notcontains 7) {
        Write-Host ("Meta's OTA updates are not fully blocked, so a firmware update can still undo this work. " +
                    "Run OpenPortal again and answer [Y] at the OTA step to block them.") -ForegroundColor Green
    }
} elseif ($ran -contains 7 -and @($DefaultPhases | Where-Object { $ran -contains $_ }).Count -eq 0) {
    if ($script:OtaGuardBlocked -eq $true) {
        Write-Host "`nPhase 7 ran on its own, and you chose to keep blocking: Meta's OTA updates are still blocked." -ForegroundColor Green
    } elseif ($script:OtaGuardOff) {
        if ($script:OtaNameUnresolved) {
            Write-Host ("`nPhase 7 ran on its own: the DNS guard is off, but the Portal still cannot resolve Meta's " +
                        "update name, so the updates cannot reach it yet. Check the Portal's Wi-Fi and Private DNS.") -ForegroundColor Green
        } else {
            Write-Host "`nPhase 7 ran on its own: the DNS guard is off, so Meta's OTA updates can reach the Portal again." -ForegroundColor Green
        }
    } else {
        Write-Host "`nPhase 7 ran on its own, and you chose to keep blocking, but Meta's OTA updates are not fully blocked." -ForegroundColor Green
    }
} else {
    Write-Host "`nStopped after phase(s) $($ran -join ','). Re-run with -Phases $($DefaultPhases -join ',') for the full setup." -ForegroundColor Green
}

# Runs that install the Google stack or do the work whose exploit run can copy the ID
# end with the registration details, including a run that only did one of them.
if (@($ran | Where-Object { @(2, 3, 5) -contains $_ }).Count -gt 0) {
    Show-PlayProtectRegistration
}
