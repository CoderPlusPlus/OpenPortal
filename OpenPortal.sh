#!/usr/bin/env bash
# OpenPortal for macOS and Linux.
#
# A bash port of OpenPortal.ps1. It adds Google Play Services/Play Store and the
# genuine Facebook Messenger to a first-generation Meta Portal (codename
# "aloha", Android 9), using the bundled portal-root-kiosk-satellite exploit.
#
# USE AT YOUR OWN RISK. Exploit-based; a brick or boot loop is possible.
# The exploit payload is built for one firmware fingerprint only:
#   Facebook/aloha_prod/aloha:9/PKQ1.191202.001/1041515800015050:user/prod-keys
# Any other build is refused before the exploit runs.
#
# Requires: adb, python3 >= 3.9. Java is required for phase 5 only.
# simpleperf and apksig.jar are downloaded into deps/ when missing.

set -u
set -o pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLROOT="${TOOLROOT:-$ROOT/portal-root-kiosk-satellite-main}"
DEPS="$ROOT/deps"
LOGS="$ROOT/logs"
PROVISIONER="$TOOLROOT/tools/provision_portal.py"
TARGET_FINGERPRINT="Facebook/aloha_prod/aloha:9/PKQ1.191202.001/1041515800015050:user/prod-keys"

PHASES="1,2,3,4,5"
SERIAL=""
ATTEMPTS=12
STACK_DIR=""
GMS_APK=""
GSF_APK=""
GSF_LOGIN_APK=""
VENDING_APKM=""
MESSENGER_APK=""
MESSENGER_DIR=""
PORTAL_IP=""
ASSUME_YES=0
DRY_RUN=0
VERBOSE=0
SKIP_MESSENGER=0

ADB="adb"
PYTHON_EXE=""
JAVA_EXE=""
APKSIG_JAR=""
LOG_DIR=""
CERT_HEX=""
CERT_SHA=""
MSG_BASE=""
MSG_PARTS=()

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
if [ -t 1 ]; then
    C_CYAN=$'\033[36m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'
    C_RED=$'\033[31m'; C_DIM=$'\033[2m'; C_RESET=$'\033[0m'
else
    C_CYAN=""; C_GREEN=""; C_YELLOW=""; C_RED=""; C_DIM=""; C_RESET=""
fi

phase()  { printf '\n%s== %s%s\n' "$C_CYAN" "$*" "$C_RESET"; }
ok()     { printf '%s[ok]  %s%s\n' "$C_GREEN" "$*" "$C_RESET"; }
notice() { printf '%s[..]  %s%s\n' "$C_YELLOW" "$*" "$C_RESET"; }
bad()    { printf '%s[!!]  %s%s\n' "$C_RED" "$*" "$C_RESET"; }
dim()    { printf '%s%s%s\n' "$C_DIM" "$*" "$C_RESET"; }

done_box() {
    local text="$1" width=64 pad left right border blank mid
    border="+$(printf '%*s' $((width - 2)) '' | tr ' ' '-')+"
    blank="|$(printf '%*s' $((width - 2)) '')|"
    pad=$((width - 2 - ${#text}))
    [ "$pad" -lt 0 ] && pad=0
    left=$((pad / 2)); right=$((pad - left))
    mid="|$(printf '%*s' "$left" '')${text}$(printf '%*s' "$right" '')|"
    printf '\n%s%s\n%s\n%s\n%s\n%s\n\n' "$C_GREEN" "$border" "$blank" "$mid" "$blank" "$border""$C_RESET"
}

die() {
    bad "$*"
    if [ -n "$LOG_DIR" ] && [ -d "$LOG_DIR" ]; then
        printf '%s  ERROR  %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$*" >>"$LOG_DIR/error.log"
        dim "See $LOG_DIR/error.log"
    fi
    printf '%sPORTAL_PROVISION_FAILED%s\n' "$C_RED" "$C_RESET"
    exit 1
}

on_interrupt() {
    bad "Interrupted. Nothing further was changed."
    [ -n "$LOG_DIR" ] && printf '%s  ERROR  interrupted\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" >>"$LOG_DIR/error.log" 2>/dev/null
    exit 130
}
trap on_interrupt INT TERM

usage() {
    cat <<'EOF'
Usage: ./OpenPortal.sh [options]

  --yes                    skip the risk confirmation prompt
  --dry-run                resolve tools and inputs, print the plan, change nothing
  --phases 1,2,3,4,5       phases to run (default all)
  --serial SERIAL          adb serial (default: auto-detect USB device)
  --attempts N             exploit attempts (default 12)
  --stack-dir DIR          directory with the four Google APK/APKM files
  --gms-apk PATH           Google Play Services APK
  --gsf-apk PATH           Google Services Framework APK
  --gsf-login-apk PATH     Google Account Manager APK
  --vending-apkm PATH      Play Store .apkm bundle
  --messenger-apk PATH     genuine com.facebook.orca APK or .xapk
  --messenger-dir DIR      directory to search for com.facebook.orca*.apk/.xapk
  --skip-messenger         apply the Messenger patch but do not install it
  --verbose                echo adb commands
  -h, --help               this help
EOF
}

# ---------------------------------------------------------------------------
# Dependency helpers
# ---------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

sha256() {
    if have shasum; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif have sha256sum; then
        sha256sum "$1" | awk '{print $1}'
    else
        die "No SHA-256 tool (shasum or sha256sum)."
    fi
}

file_size() { wc -c <"$1" | tr -d ' '; }

mtime() {
    if stat -f %m "$1" >/dev/null 2>&1; then
        stat -f %m "$1"
    else
        stat -c %Y "$1"
    fi
}

download() {
    local url="$1" out="$2"
    mkdir -p "$(dirname "$out")"
    notice "downloading $(basename "$out") ..."
    rm -f "$out.download"
    curl -fL --retry 3 --connect-timeout 20 -o "$out.download" "$url" \
        || die "Download failed: $url"
    mv -f "$out.download" "$out"
}

is_zip() {
    [ -f "$1" ] || return 1
    [ "$(od -An -tx1 -N2 "$1" | tr -d ' \n')" = "504b" ]
}

resolve_adb() {
    if have adb; then
        ADB="$(command -v adb)"
    elif [ -n "${ANDROID_HOME:-}" ] && [ -x "$ANDROID_HOME/platform-tools/adb" ]; then
        ADB="$ANDROID_HOME/platform-tools/adb"
    elif [ -x "$HOME/Library/Android/sdk/platform-tools/adb" ]; then
        ADB="$HOME/Library/Android/sdk/platform-tools/adb"
    else
        die "adb not found. Install it with: brew install --cask android-platform-tools"
    fi
    printf 'adb:    %s\n' "$ADB"
}

resolve_python() {
    if ! have python3; then
        die "python3 not found. Install it with: brew install python"
    fi
    PYTHON_EXE="$(command -v python3)"
    if ! "$PYTHON_EXE" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
        die "python3 is older than 3.9 ($("$PYTHON_EXE" -V 2>&1)). Install a newer one with: brew install python"
    fi
    printf 'Python: %s (%s)\n' "$PYTHON_EXE" "$("$PYTHON_EXE" -V 2>&1)"
}

resolve_java() {
    if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then
        JAVA_EXE="$JAVA_HOME/bin/java"
    elif have java; then
        JAVA_EXE="$(command -v java)"
    elif [ -x /usr/libexec/java_home ]; then
        local home
        home="$(/usr/libexec/java_home 2>/dev/null)" || home=""
        [ -n "$home" ] && [ -x "$home/bin/java" ] && JAVA_EXE="$home/bin/java"
    fi
    [ -n "$JAVA_EXE" ] || die "Java not found. Install it with: brew install temurin"
    printf 'Java:   %s\n' "$JAVA_EXE"
}

resolve_simpleperf() {
    local expected="$DEPS/ndk/simpleperf/bin/android/arm64/simpleperf"
    local want_size=4106416
    local want_sha="7eb29ecba8ae792397bd8c1b0fcd874fed0dc4c44d0cf9cb284e948f80cfe7e5"
    local url="https://android.googlesource.com/platform/prebuilts/simpleperf/+/refs/tags/ndk-r28c/bin/android/arm64/simpleperf?format=TEXT"
    local tmp="$DEPS/simpleperf.download" decoded="$DEPS/simpleperf.decoded"

    if [ -f "$expected" ] \
        && [ "$(file_size "$expected")" = "$want_size" ] \
        && [ "$(sha256 "$expected")" = "$want_sha" ]; then
        printf 'simpleperf: %s\n' "$expected"
    elif [ "$DRY_RUN" = 1 ]; then
        printf 'simpleperf: %s  (would download)\n' "$expected"
    else
        [ -f "$expected" ] && notice "simpleperf is damaged; fetching a fresh copy ..." \
            || notice "simpleperf not found; fetching from AOSP prebuilts ..."
        mkdir -p "$(dirname "$expected")"
        download "$url" "$tmp"
        "$PYTHON_EXE" -c 'import base64,sys; open(sys.argv[2],"wb").write(base64.b64decode(open(sys.argv[1],"rb").read()))' "$tmp" "$decoded" \
            || die "Could not decode the simpleperf download."
        if [ "$(file_size "$decoded")" != "$want_size" ] || [ "$(sha256 "$decoded")" != "$want_sha" ]; then
            local got_size got_sha
            got_size="$(file_size "$decoded")"; got_sha="$(sha256 "$decoded")"
            rm -f "$tmp" "$decoded"
            die "simpleperf download failed verification (sha256=$got_sha size=$got_size)."
        fi
        mv -f "$decoded" "$expected"
        rm -f "$tmp"
        printf 'simpleperf: %s  (downloaded)\n' "$expected"
    fi
    export PORTAL_SIMPLEPERF="$expected"
}

resolve_apksig() {
    local local_jar="$DEPS/apksig.jar"
    if [ -f "$local_jar" ]; then
        APKSIG_JAR="$local_jar"
    else
        local root bt newest
        for root in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Library/Android/sdk" "$HOME/Android/Sdk"; do
            [ -n "$root" ] || continue
            bt="$root/build-tools"
            [ -d "$bt" ] || continue
            newest="$(ls -1 "$bt" 2>/dev/null | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)"
            if [ -n "$newest" ] && [ -f "$bt/$newest/lib/apksigner.jar" ]; then
                APKSIG_JAR="$bt/$newest/lib/apksigner.jar"
                break
            fi
        done
        if [ -z "$APKSIG_JAR" ]; then
            if [ "$DRY_RUN" = 1 ]; then
                printf 'apksig: %s  (would download)\n' "$local_jar"
                APKSIG_JAR="$local_jar"
            else
                notice "apksig not found; fetching it ..."
                download "https://dl.google.com/dl/android/maven2/com/android/tools/build/apksig/8.7.3/apksig-8.7.3.jar" "$local_jar"
                APKSIG_JAR="$local_jar"
            fi
        fi
    fi
    printf 'apksig: %s\n' "$APKSIG_JAR"
}

# ---------------------------------------------------------------------------
# adb helpers
# ---------------------------------------------------------------------------
adb_do() {
    if [ "$VERBOSE" = 1 ]; then
        dim "adb ${SERIAL:+-s "$SERIAL"} $*"
    fi
    if [ -n "$SERIAL" ]; then
        "$ADB" -s "$SERIAL" "$@"
    else
        "$ADB" "$@"
    fi
}

# Run adb; prints combined output with CR stripped; returns adb's status.
adb_quiet() {
    local out rc
    out="$(adb_do "$@" 2>&1)"; rc=$?
    printf '%s' "$out" | tr -d '\r'
    return $rc
}

adb_need() {
    local out
    out="$(adb_quiet "$@")"
    local rc=$?
    if [ $rc -ne 0 ]; then
        die "adb $* failed ($rc): $out"
    fi
    printf '%s' "$out"
}

resolve_serial() {
    if [ -n "$SERIAL" ]; then
        local state
        state="$(adb_quiet get-state)"
        [ "$state" = "device" ] || die "Serial '$SERIAL' is not ready (state: '$state'). Enable USB debugging and replug."
        return 0
    fi
    local devices usb
    devices="$(adb_quiet devices | awk '$2 == "device" {print $1}')"
    usb="$(printf '%s\n' "$devices" | grep -v ':' | head -1)"
    [ -n "$usb" ] || usb="$(printf '%s\n' "$devices" | head -1)"
    [ -n "$usb" ] || die "No adb device. Enable Developer options + USB debugging, replug, and accept the prompt on the Portal."
    SERIAL="$usb"
}

wait_portal_ready() {
    local timeout="${1:-120}" deadline state boot told=0
    deadline=$(( $(date +%s) + timeout ))
    while :; do
        state="$(adb_quiet get-state 2>/dev/null)"
        if [ "$state" = "device" ]; then
            boot="$(adb_quiet shell getprop sys.boot_completed 2>/dev/null)"
            [ "$boot" = "1" ] && return 0
        elif [ "$state" = "unauthorized" ] && [ "$told" = 0 ]; then
            notice "On the Portal's screen, tap 'Allow' on the 'Allow USB debugging?' prompt."
            told=1
        fi
        [ "$(date +%s)" -ge "$deadline" ] && return 1
        sleep 3
    done
}

portal_ip() {
    [ -n "$PORTAL_IP" ] && { printf '%s' "$PORTAL_IP"; return 0; }
    local out ip
    out="$(adb_quiet shell "ip -4 addr show wlan0")"
    ip="$(printf '%s\n' "$out" | sed -n 's/.*inet \([0-9][0-9.]*\)\/.*/\1/p' | head -1)"
    [ -n "$ip" ] || return 1
    PORTAL_IP="$ip"
    printf '%s' "$PORTAL_IP"
}

test_recovery_channel() {
    local prop ip id
    prop="$(adb_quiet shell getprop persist.adb.tcp.port)"
    [ "$prop" = "5555" ] || return 1
    ip="$(portal_ip)" || return 1
    "$ADB" connect "$ip:5555" >/dev/null 2>&1
    id="$("$ADB" -s "$ip:5555" shell id 2>&1 | tr -d '\r')"
    case "$id" in
        *uid=2000*) return 0 ;;
        *) return 1 ;;
    esac
}

wait_recovery_channel() {
    local timeout="${1:-120}" deadline
    deadline=$(( $(date +%s) + timeout ))
    while :; do
        test_recovery_channel && return 0
        [ "$(date +%s)" -ge "$deadline" ] && return 1
        PORTAL_IP=""
        sleep 5
    done
}

recovery_hint() {
    notice "The Portal is not reachable over ADB. The Portal does not keep ADB enabled"
    notice "across reboots, so after each reboot you may need to:"
    notice "  1. On the Portal: Settings -> Debug -> ADB Enabled (turn it back on)."
    notice "  2. Tap Allow if an 'Allow USB debugging?' prompt appears."
    notice "  3. If it still will not reconnect, run:  adb -d tcpip 5555"
    notice "Then re-run OpenPortal; it resumes where it left off."
}

# ---------------------------------------------------------------------------
# Package helpers
# ---------------------------------------------------------------------------
package_installed() {
    local pkg="$1" out line
    out="$(adb_quiet shell pm list packages "$pkg")"
    while IFS= read -r line; do
        [ "$(printf '%s' "$line" | tr -d ' \r')" = "package:$pkg" ] && return 0
    done <<EOF
$out
EOF
    return 1
}

install_apk() {
    local path="$1" pkg="$2" out
    [ -f "$path" ] || die "Missing APK for $pkg: $path"
    printf 'install %s  <- %s\n' "$pkg" "$(basename "$path")"
    out="$(adb_do install -r "$path" 2>&1 | tr -d '\r')"
    printf '%s\n' "$out"
    package_installed "$pkg" || die "Install reported success but $pkg is not present"
}

disable_app_verifier() {
    local cur
    cur="$(adb_quiet shell settings get global package_verifier_enable)"
    if [ "$cur" != "0" ]; then
        printf 'disabling package verifier (was %s)\n' "$cur"
        adb_do shell settings put global package_verifier_enable 0 >/dev/null
    fi
    cur="$(adb_quiet shell settings get global verifier_verify_adb_installs)"
    if [ "$cur" != "0" ]; then
        printf 'disabling adb-install verification (was %s)\n' "$cur"
        adb_do shell settings put global verifier_verify_adb_installs 0 >/dev/null
    fi
    local disabled
    disabled="$(adb_quiet shell "pm list packages -d -u")"
    if ! printf '%s\n' "$disabled" | grep 'com.facebook.appverifier' >/dev/null; then
        printf "disabling Meta's app verifier (com.facebook.appverifier)\n"
        adb_do shell pm disable-user --user 0 com.facebook.appverifier >/dev/null 2>&1
    fi
}

# ---------------------------------------------------------------------------
# File discovery
# ---------------------------------------------------------------------------
# newest_file DIR GLOB [apk_only]
# apk_only also accepts extensionless ZIP/APK files, as browsers sometimes save.
newest_file() {
    local dir="$1" pattern="$2" apk_only="${3:-0}"
    [ -n "$dir" ] && [ -d "$dir" ] || return 1
    local p name best="" best_t=0 t basepat
    basepat="${pattern%.apk}"
    while IFS= read -r p; do
        [ -f "$p" ] || continue
        name="${p##*/}"
        local match=0
        # shellcheck disable=SC2254  # $pattern is a glob on purpose
        case "$name" in
            $pattern) match=1 ;;
        esac
        if [ "$match" = 0 ] && [ "$apk_only" = 1 ]; then
            case "$name" in
                *.apk|*.apkm|*.xapk) : ;;
                *)
                    # shellcheck disable=SC2254  # $basepat is a glob on purpose
                    case "$name" in
                        $basepat) match=1 ;;
                    esac
                    ;;
            esac
        fi
        [ "$match" = 1 ] || continue
        is_zip "$p" || continue
        t="$(mtime "$p")"
        if [ "$t" -gt "$best_t" ]; then best="$p"; best_t="$t"; fi
    done <<EOF
$(find "$dir" -maxdepth 1 -type f 2>/dev/null)
EOF
    [ -n "$best" ] && printf '%s' "$best"
}

# Highest com.google.android.gms_<x.y.z> APK in DIR.
newest_gms() {
    local dir="$1"
    [ -n "$dir" ] && [ -d "$dir" ] || return 1
    local p name ver best="" tmp
    tmp="$(mktemp "${TMPDIR:-/tmp}/oportal-gms.XXXXXX")"
    while IFS= read -r p; do
        [ -f "$p" ] || continue
        name="${p##*/}"
        case "$name" in *.xapk|*.apkm) continue ;; esac
        ver="$(printf '%s' "$name" | sed -n 's/.*com\.google\.android\.gms_\([0-9][0-9.]*\).*/\1/p')"
        [ -n "$ver" ] || continue
        is_zip "$p" || continue
        printf '%s|%s\n' "$ver" "$p" >>"$tmp"
    done <<EOF
$(find "$dir" -maxdepth 1 -type f 2>/dev/null)
EOF
    if [ -s "$tmp" ]; then
        best="$(sort -t'|' -k1,1V "$tmp" | tail -1)"
        best="${best#*|}"
        rm -f "$tmp"
        [ -n "$best" ] && printf '%s' "$best"
        return 0
    fi
    rm -f "$tmp"
    return 1
}

find_stack_dir() {
    local d
    for d in "$STACK_DIR" "$ROOT/stack" "$HOME/Downloads/play"; do
        [ -n "$d" ] && [ -d "$d" ] || continue
        if [ -n "$(newest_gms "$d")" ]; then printf '%s' "$d"; return 0; fi
    done
    for d in "$STACK_DIR" "$ROOT/stack" "$HOME/Downloads/play"; do
        [ -n "$d" ] && [ -d "$d" ] && { printf '%s' "$d"; return 0; }
    done
    return 1
}

# ---------------------------------------------------------------------------
# Cert helpers
# ---------------------------------------------------------------------------
sig_hashcode() {
    local hex="$1" h=1 i b sx
    i=0
    while [ "$i" -lt "${#hex}" ]; do
        b=$((16#${hex:$i:2}))
        if [ "$b" -gt 127 ]; then sx=$((b - 256)); else sx=$b; fi
        h=$(( (31 * h + sx) & 0xffffffff ))
        i=$((i + 2))
    done
    printf '%x' "$h"
}

# Sets CERT_HEX and CERT_SHA for an APK at the given SDK level.
get_apk_cert() {
    local apk="$1" sdk="$2" out
    [ -f "$apk" ] || die "APK not found: $apk"
    [ -n "$JAVA_EXE" ] || resolve_java
    [ -n "$APKSIG_JAR" ] || resolve_apksig
    out="$("$JAVA_EXE" -cp "$APKSIG_JAR:$ROOT/tools" ExtractApkCert "$apk" "$sdk" 2>&1 | tr -d '\r')"
    CERT_HEX="$(printf '%s\n' "$out" | sed -n 's/^DER=\([0-9a-fA-F]*\).*/\1/p' | head -1)"
    CERT_SHA="$(printf '%s\n' "$out" | sed -n 's/^SHA256=\([0-9a-fA-F]*\).*/\1/p' | head -1)"
    [ -n "$CERT_HEX" ] || die "Could not extract a signing cert from $apk\n$out"
}

# ---------------------------------------------------------------------------
# Provisioner
# ---------------------------------------------------------------------------
run_provisioner() {
    local rc reason
    local -a cmd=("$PYTHON_EXE" "$PROVISIONER" "$@")
    printf '# OpenPortal provisioner run %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" >"$LOG_DIR/provisioner.log"
    "${cmd[@]}" 2>&1 | tee -a "$LOG_DIR/provisioner.log"
    rc=${PIPESTATUS[0]}
    reason="$(grep '^PROVISION_ERROR:' "$LOG_DIR/provisioner.log" | tail -1)"
    [ -n "$reason" ] || reason="$(grep -v '^[[:space:]]*$' "$LOG_DIR/provisioner.log" | tail -1)"
    PROVISION_ERROR="$reason"
    return $rc
}

assert_build_outputs() {
    local missing=() p
    for p in \
        "$TOOLROOT/exploit/build/preload-portal-aloha-1041515800015050.so" \
        "$TOOLROOT/exploit-sentinel/build/portal-exploit-sentinel.apk" \
        "$TOOLROOT/uid1000-helper/build/portal-camera-led-watch-aloha" \
        "$TOOLROOT/uid1000-helper/build/portal-uid1000-hook-aloha.bin" \
        "$TOOLROOT/uid1000-helper/build/portal-uid1000-runtime.apk"; do
        [ -f "$p" ] || missing+=("$p")
    done
    if [ "${#missing[@]}" -gt 0 ]; then
        local list
        list="$(printf '    %s\n' "${missing[@]}")"
        die "Missing prebuilt file(s) needed by this run:
$list
Run the provisioner on a Linux build host (WSL counts) without --skip-build to build them, or restore them from the release bundle."
    fi
}

assert_fingerprint() {
    local fp="$1"
    [ "$fp" = "$TARGET_FINGERPRINT" ] || die "Unsupported firmware.

  device:   $fp
  expected: $TARGET_FINGERPRINT

The bundled exploit is built for build 1041515800015050 only. No phase that
uses the exploit can run on this unit.

Builds at or after 1041552900018050 carry the GhostLock fix (CVE-2026-43499),
so the exploit cannot land even with corrected offsets. Phase 2 can still
install the Google stack, but phase 4 needs phase 3's grant, and phase 3 needs
the exploit. See docs/macos.md."
}

new_log_dir() {
    local base
    base="$LOGS/$(date '+%Y%m%d-%H%M%S')"
    LOG_DIR="$base"
    if [ -e "$LOG_DIR" ]; then LOG_DIR="$base-$$"; fi
    mkdir -p "$LOG_DIR"
    printf 'Logs:          %s\n' "$LOG_DIR"
}

# ---------------------------------------------------------------------------
# Phases
# ---------------------------------------------------------------------------
phase1() {
    phase "Phase 1 - root exploit + TCP 5555 recovery channel"
    resolve_serial
    printf 'Device serial: %s\n' "$SERIAL"
    wait_portal_ready 120 || { recovery_hint; die "The Portal is not ready (ADB not connected, or still booting)."; }
    printf 'Model:         %s\n' "$(adb_quiet shell getprop ro.product.model)"
    local fp
    fp="$(adb_quiet shell getprop ro.build.fingerprint)"
    printf 'Fingerprint:   %s\n' "$fp"

    # Fail fast on an unsupported build: no need to wait out the recovery probe
    # when the exploit payload cannot run here anyway.
    assert_fingerprint "$fp"

    if wait_recovery_channel 15; then
        ok "Already at step 1 (persist.adb.tcp.port=5555 and a TCP shell works). Skipping."
        return 0
    fi

    assert_build_outputs
    resolve_simpleperf

    notice "This runs the kernel exploit and reboots the Portal a few times. Keep USB connected."
    if ! run_provisioner --serial "$SERIAL" --persistent-wireless-adb \
            --attempts "$ATTEMPTS" --log-dir "$LOG_DIR" --skip-build; then
        recovery_hint
        die "Provisioner failed: $PROVISION_ERROR"
    fi

    PORTAL_IP=""
    wait_portal_ready 180 || { recovery_hint; die "Phase 1 did not verify: the Portal did not come back after the exploit."; }
    wait_recovery_channel 180 || { recovery_hint; die "Phase 1 did not verify: persist.adb.tcp.port=5555 / TCP shell not working. Make sure the Portal is connected to Wi-Fi (the TCP channel needs a wlan0 IP)."; }
    ok "Phase 1 verified: TCP 5555 recovery channel is live."
}

phase2() {
    phase "Phase 2 - install the real Google stack (no stub)"
    resolve_serial
    wait_portal_ready 120 || { recovery_hint; die "The Portal is not ready (ADB not connected, or still booting)."; }

    disable_app_verifier

    local dir gms gsf gsf_login vending
    dir="$(find_stack_dir)" || true
    [ -n "$dir" ] && printf 'stack:  %s\n' "$dir"

    if [ -n "$GMS_APK" ]; then gms="$GMS_APK"; else gms="$(newest_gms "$dir")"; fi
    if [ -n "$GSF_APK" ]; then gsf="$GSF_APK"; else gsf="$(newest_file "$dir" 'com.google.android.gsf_*.apk' 1)"; fi
    if [ -n "$GSF_LOGIN_APK" ]; then gsf_login="$GSF_LOGIN_APK"; else gsf_login="$(newest_file "$dir" 'com.google.android.gsf.login_*.apk' 1)"; fi
    if [ -n "$VENDING_APKM" ]; then vending="$VENDING_APKM"; else vending="$(newest_file "$dir" 'com.android.vending_*.apkm')"; fi

    local pair name path
    for pair in "GMS|$gms" "GSF|$gsf" "GSF login|$gsf_login" "Play Store|$vending"; do
        name="${pair%%|*}"; path="${pair#*|}"
        if [ -z "$path" ] || [ ! -f "$path" ]; then
            local where="in the stack folder"
            [ -n "$dir" ] && where="in $dir"
            die "Missing $name APK. Put the Google stack files $where (or pass --gms-apk/--gsf-apk/--gsf-login-apk/--vending-apkm)."
        fi
        printf '%-11s %s\n' "$name" "$(basename "$path")"
    done

    if package_installed "com.portal.gsfstub"; then
        notice "Removing GSF stub (com.portal.gsfstub)"
        adb_do uninstall com.portal.gsfstub >/dev/null 2>&1
    fi

    if package_installed "com.google.android.gsf"; then
        printf 'com.google.android.gsf already installed; skipping\n'
    else
        install_apk "$gsf" "com.google.android.gsf"
    fi
    if package_installed "com.google.android.gsf.login"; then
        printf 'com.google.android.gsf.login already installed; skipping\n'
    else
        install_apk "$gsf_login" "com.google.android.gsf.login"
    fi

    local want_gms have_gms=""
    want_gms="$(basename "$gms" | sed -n 's/.*com\.google\.android\.gms_\([0-9][0-9.]*\).*/\1/p')"
    if package_installed "com.google.android.gms"; then
        have_gms="$(adb_quiet shell dumpsys package com.google.android.gms | sed -n 's/.*versionName=\([^ ]*\).*/\1/p' | head -1)"
    fi
    if [ -n "$have_gms" ] && [ -n "$want_gms" ]; then
        case "$have_gms" in
            "$want_gms"*) printf 'com.google.android.gms %s already installed; skipping\n' "$have_gms" ;;
            *) install_apk "$gms" "com.google.android.gms" ;;
        esac
    else
        install_apk "$gms" "com.google.android.gms"
    fi

    if package_installed "com.android.vending"; then
        printf 'com.android.vending already installed; leaving it\n'
    else
        local splits="$LOG_DIR/vending_splits" zip="$LOG_DIR/vending.zip" parts=()
        rm -rf "$splits"; mkdir -p "$splits"
        cp -f "$vending" "$zip"
        unzip -q -o "$zip" -d "$splits" || die "Could not unpack the Play Store bundle: $vending"
        [ -f "$splits/base.apk" ] && parts+=("$splits/base.apk")
        [ -f "$splits/split_config.arm64_v8a.apk" ] && parts+=("$splits/split_config.arm64_v8a.apk")
        [ -f "$splits/split_config.en.apk" ] && parts+=("$splits/split_config.en.apk")
        [ "${#parts[@]}" -gt 0 ] || die "The Play Store bundle contained no base.apk: $vending"
        printf 'install-multiple com.android.vending  <- %s apk(s)\n' "${#parts[@]}"
        adb_do install-multiple "${parts[@]}" 2>&1 | tr -d '\r'
    fi

    local pkg
    for pkg in com.google.android.gsf com.google.android.gsf.login com.google.android.gms com.android.vending; do
        package_installed "$pkg" || die "Phase 2 did not verify: $pkg not installed"
    done
    printf 'GMS versionName=%s\n' "$(adb_quiet shell dumpsys package com.google.android.gms | sed -n 's/.*versionName=\([^ ]*\).*/\1/p' | head -1)"
    ok "Phase 2 verified: real Google stack installed (no stub)."
}

phase3() {
    phase "Phase 3 - grant the Google apps their signature|privileged permissions"
    resolve_serial

    local fw_sigs
    fw_sigs="$(adb_quiet shell "dumpsys package android | grep -i 'past signatures'")"
    if printf '%s\n' "$fw_sigs" | grep 'past signatures:.*flags: 4' >/dev/null; then
        ok "Framework already has a PERMISSION-capable past signature; skipping Phase 3."
        return 0
    fi

    wait_portal_ready 120 || { recovery_hint; die "The Portal is not ready (ADB not connected, or still booting)."; }
    assert_build_outputs
    resolve_simpleperf

    if test_recovery_channel; then
        ok "Recovery channel verified (persist.adb.tcp.port=5555, TCP shell works)."
    else
        notice "TCP 5555 recovery channel is NOT working; a boot loop would need a factory reset."
    fi

    local fp
    fp="$(adb_quiet shell getprop ro.build.fingerprint)"
    assert_fingerprint "$fp"

    printf 'Grant cert of: com.google.android.gms\n'
    notice "This injects Google's cert as a PERMISSION-capable past signature of the framework, then reboots."
    if ! run_provisioner --serial "$SERIAL" --permission-grants \
            --permission-grant-packages "com.google.android.gms" \
            --attempts "$ATTEMPTS" --log-dir "$LOG_DIR" --skip-build; then
        recovery_hint
        die "Provisioner failed: $PROVISION_ERROR. If the Portal is boot-looping, recover with: adb connect <ip>:5555 ; \"$PYTHON_EXE\" \"$PROVISIONER\" --serial <ip>:5555 --permission-grants-restore --skip-build"
    fi

    PORTAL_IP=""
    wait_portal_ready 180 || { recovery_hint; die "Phase 3 did not verify: the Portal did not come back after the exploit."; }
    local boot
    boot="$(adb_quiet shell getprop sys.boot_completed)"
    [ "$boot" = "1" ] || die "Phase 3 did not verify: sys.boot_completed=$boot"
    adb_quiet shell "dumpsys package android | grep -i 'past signatures'"
    ok "Phase 3 ran and the device booted. (Launching the Play Store and signing in are manual, after Phase 4.)"
}

phase4() {
    phase "Phase 4 - allow Play Store installs + verify Google Services"
    resolve_serial
    wait_portal_ready 120 || { recovery_hint; die "The Portal is not ready (ADB not connected, or still booting)."; }

    disable_app_verifier
    [ "$(adb_quiet shell settings get global package_verifier_enable)" = "0" ] \
        || die "could not disable the package verifier"

    local pkg d
    for pkg in com.google.android.gms com.android.vending; do
        d="$(adb_quiet shell dumpsys package "$pkg")"
        printf '%s\n' "$d" | grep 'MANAGE_USERS: granted=true' >/dev/null \
            || die "$pkg does not have MANAGE_USERS granted (run Phase 3 first)"
        ok "$pkg MANAGE_USERS granted"
    done

    ok "Phase 4 done: the Play Store can install apps and Google Services is privileged."
    printf 'Manual: in the Play Store, install Google Home / Photos / YouTube, then sign in through Photos.\n'
}

# Messenger signing cert (Facebook, issued 2009, valid to 2050, never rotated).
MESSENGER_CERT_HEX="30820268308201d102044a9c4610300d06092a864886f70d0101040500307a310b3009060355040613025553310b3009060355040813024341311230100603550407130950616c6f20416c746f31183016060355040a130f46616365626f6f6b204d6f62696c653111300f060355040b130846616365626f6f6b311d301b0603550403131446616365626f6f6b20436f72706f726174696f6e3020170d3039303833313231353231365a180f32303530303932353231353231365a307a310b3009060355040613025553310b3009060355040813024341311230100603550407130950616c6f20416c746f31183016060355040a130f46616365626f6f6b204d6f62696c653111300f060355040b130846616365626f6f6b311d301b0603550403131446616365626f6f6b20436f72706f726174696f6e30819f300d06092a864886f70d010101050003818d0030818902818100c207d51df8eb8c97d93ba0c8c1002c928fab00dc1b42fca5e66e99cc3023ed2d214d822bc59e8e35ddcf5f44c7ae8ade50d7e0c434f500e6c131f4a2834f987fc46406115de2018ebbb0d5a3c261bd97581ccfef76afc7135a6d59e8855ecd7eacc8f8737e794c60a761c536b72b11fac8e603f5da1a2d54aa103b8a13c0dbc10203010001300d06092a864886f70d0101040500038181005ee9be8bcbb250648d3b741290a82a1c9dc2e76a0af2f2228f1d9f9c4007529c446a70175c5a900d5141812866db46be6559e2141616483998211f4a673149fb2232a10d247663b26a9031e15f84bc1c74d141ff98a02d76f85b2c8ab2571b6469b232d8e768a7f7ca04f7abe4a775615916c07940656b58717457b42bd928a2"

set_presence_messenger_trust() {
    local client_hex="$1" sdk remote local_apk host_hex
    assert_build_outputs
    sdk="$(adb_quiet shell getprop ro.build.version.sdk)"
    remote="$(adb_quiet shell "ls /system/priv-app/aloha_presence_release/ | grep -i '\.apk'" | head -1)"
    [ -n "$remote" ] || die "Could not locate the installed presence APK."
    local_apk="$LOG_DIR/portal-presence.apk"
    adb_do pull "/system/priv-app/aloha_presence_release/$remote" "$local_apk" >/dev/null 2>&1 \
        || die "Could not pull the presence APK."
    get_apk_cert "$local_apk" "$sdk"
    host_hex="$CERT_HEX"
    printf 'presence cert  sha256=%s... hashCode=%s\n' "$(printf '%s' "$CERT_SHA" | cut -c1-16)" "$(sig_hashcode "$host_hex")"

    notice "Injecting presence's own cert first, then the Messenger cert."
    export PORTAL_SKIP_CLEAN_BOOT=1
    if ! run_provisioner --serial "$SERIAL" --permission-grants \
            --permission-grant-host "com.facebook.alohaservices.presence" \
            --permission-grant-packages "com.facebook.alohaservices.presence" \
            --permission-grant-cert "$host_hex,$client_hex" \
            --attempts "$ATTEMPTS" --log-dir "$LOG_DIR" --skip-build; then
        unset PORTAL_SKIP_CLEAN_BOOT
        recovery_hint
        die "Provisioner failed: $PROVISION_ERROR"
    fi
    unset PORTAL_SKIP_CLEAN_BOOT

    PORTAL_IP=""
    wait_portal_ready 180 || { recovery_hint; die "The Portal did not come back after the Messenger patch."; }
}

extract_xapk() {
    local xapk="$1" dir parts=() p base=""
    dir="$LOG_DIR/xapk_unpacked"
    rm -rf "$dir"; mkdir -p "$dir"
    unzip -q -o "$xapk" -d "$dir" || die "Could not unpack $xapk"
    while IFS= read -r p; do
        [ -f "$p" ] || continue
        parts+=("$p")
        [ "$(basename "$p")" = "base.apk" ] && base="$p"
    done <<EOF
$(find "$dir" -type f -name '*.apk')
EOF
    [ "${#parts[@]}" -gt 0 ] || die "The Messenger bundle contained no APKs: $xapk"
    [ -n "$base" ] || base="${parts[0]}"
    MSG_BASE="$base"
    MSG_PARTS=("${parts[@]}")
}

get_messenger_apk() {
    local hit xapk d
    if [ -n "$MESSENGER_APK" ]; then
        [ -f "$MESSENGER_APK" ] || die "--messenger-apk not found: $MESSENGER_APK"
        case "$MESSENGER_APK" in
            *.xapk) extract_xapk "$MESSENGER_APK"; return 0 ;;
            *) MSG_BASE="$MESSENGER_APK"; MSG_PARTS=("$MESSENGER_APK"); return 0 ;;
        esac
    fi
    for d in "$MESSENGER_DIR" "$ROOT/stack" "$ROOT/messenger" "$HOME/Downloads" "$LOG_DIR"; do
        [ -d "$d" ] || continue
        hit="$(newest_file "$d" 'com.facebook.orca*.apk' 1)"
        if [ -n "$hit" ]; then MSG_BASE="$hit"; MSG_PARTS=("$hit"); return 0; fi
        xapk="$(ls -1t "$d"/com.facebook.orca*.xapk 2>/dev/null | head -1)"
        if [ -n "$xapk" ]; then extract_xapk "$xapk"; return 0; fi
    done
    die "No Messenger APK. Pass --messenger-apk <path>, put a genuine com.facebook.orca APK in $ROOT/stack or $ROOT/messenger, or skip with --skip-messenger."
}

phase5() {
    phase "Phase 5 - genuine Messenger (no rename/re-sign workaround)"
    resolve_serial
    wait_portal_ready 120 || { recovery_hint; die "The Portal is not ready (ADB not connected, or still booting)."; }

    local known_hash fp
    known_hash="$(sig_hashcode "$MESSENGER_CERT_HEX")"
    printf 'Messenger cert (known) hashCode=%s\n' "$known_hash"

    local presence_sigs
    presence_sigs="$(adb_quiet shell "dumpsys package com.facebook.alohaservices.presence | grep -i 'past signatures'")"
    case "$presence_sigs" in
        *"$known_hash"*) ok "presence already trusts the Messenger cert; skipping the injection." ;;
        *)
            fp="$(adb_quiet shell getprop ro.build.fingerprint)"
            assert_fingerprint "$fp"
            resolve_java
            resolve_apksig
            set_presence_messenger_trust "$MESSENGER_CERT_HEX"
            ;;
    esac

    printf '\nThe Messenger patch is installed.  Do you want to install the latest Facebook Messenger now?\n'
    if [ "$SKIP_MESSENGER" = 1 ]; then
        ok "Skipping the Messenger install. The patch is applied, so you can install Messenger from the Play Store any time."
        return 0
    fi
    if ! ask_yes_no "Type [Y] to install Facebook Messenger on the Portal now or [N] to skip this step." \
            "Invalid key, please type [Y] to install Facebook Messenger on the Portal now or [N] to skip this step."; then
        ok "Skipping the Messenger install. The patch is applied, so you can install Messenger from the Play Store any time."
        return 0
    fi

    resolve_java
    resolve_apksig
    get_messenger_apk
    printf 'Messenger APK: %s\n' "$(basename "$MSG_BASE")"
    local sdk client_hash
    sdk="$(adb_quiet shell getprop ro.build.version.sdk)"
    get_apk_cert "$MSG_BASE" "$sdk"
    client_hash="$(sig_hashcode "$CERT_HEX")"
    printf 'Messenger cert sha256=%s... hashCode=%s\n' "$(printf '%s' "$CERT_SHA" | cut -c1-16)" "$client_hash"
    if [ "$client_hash" != "$known_hash" ]; then
        notice "The fetched Messenger is signed by a different certificate ($client_hash); re-applying the patch."
        set_presence_messenger_trust "$CERT_HEX"
    fi

    disable_app_verifier
    local out rc
    if [ "${#MSG_PARTS[@]}" -gt 1 ]; then
        printf 'install-multiple -r  (%s apks)\n' "${#MSG_PARTS[@]}"
        out="$(adb_do install-multiple -r "${MSG_PARTS[@]}" 2>&1 | tr -d '\r')"; rc=$?
    else
        printf 'install -r %s\n' "$(basename "$MSG_BASE")"
        out="$(adb_do install -r "$MSG_BASE" 2>&1 | tr -d '\r')"; rc=$?
    fi
    printf '%s\n' "$out"
    if [ $rc -ne 0 ] || ! printf '%s\n' "$out" | grep 'Success' >/dev/null; then
        die "Messenger install failed:
$out"
    fi
    package_installed "com.facebook.orca" || die "com.facebook.orca is not present after install"
    printf 'Messenger versionName=%s\n' "$(adb_quiet shell dumpsys package com.facebook.orca | sed -n 's/.*versionName=\([^ ]*\).*/\1/p' | head -1)"
    ok "Phase 5 verified: genuine Messenger installed (no rename/re-sign)."
}

# ---------------------------------------------------------------------------
# Prompts
# ---------------------------------------------------------------------------
ask_yes_no() {
    local prompt="$1" invalid="$2" key
    while :; do
        printf '%s\n' "$prompt"
        if [ -r /dev/tty ]; then
            IFS= read -r key </dev/tty || return 1
        else
            IFS= read -r key || return 1
        fi
        key="$(printf '%s' "$key" | tr '[:lower:]' '[:upper:]')"
        case "$key" in
            Y) return 0 ;;
            N) return 1 ;;
            *) printf '%s\n\n' "$invalid" ;;
        esac
    done
}

confirm_risk() {
    printf '\n'
    printf '%sUSE AT YOUR OWN RISK.  I AM NOT RESPONSIBLE IF THE SCRIPT RESULTS IN A BRICKED DEVICE!%s\n\n' "$C_YELLOW" "$C_RESET"
    printf "I've tested the script myself, but like any script that uses exploits, there's always a\n"
    printf 'small risk of a boot loop or other unrecoverable error happening.  You agree by using the\n'
    printf 'script that you have read and understand this warning.\n\n'
    ask_yes_no "Press [Y] to acknowledge and continue or [N] to exit." \
        "Invalid key, please choose [Y] to acknowledge the warning and continue or [N] to exit."
}

# ---------------------------------------------------------------------------
# Selection and main
# ---------------------------------------------------------------------------
phase_selected() {
    case ",$PHASES," in
        *",$1,"*) return 0 ;;
        *) return 1 ;;
    esac
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --yes) ASSUME_YES=1 ;;
            --dry-run) DRY_RUN=1 ;;
            --verbose) VERBOSE=1 ;;
            --skip-messenger) SKIP_MESSENGER=1 ;;
            --phases) shift; PHASES="${1:-}" ;;
            --serial) shift; SERIAL="${1:-}" ;;
            --attempts) shift; ATTEMPTS="${1:-}" ;;
            --stack-dir) shift; STACK_DIR="${1:-}" ;;
            --gms-apk) shift; GMS_APK="${1:-}" ;;
            --gsf-apk) shift; GSF_APK="${1:-}" ;;
            --gsf-login-apk) shift; GSF_LOGIN_APK="${1:-}" ;;
            --vending-apkm|--vending-bundle) shift; VENDING_APKM="${1:-}" ;;
            --messenger-apk) shift; MESSENGER_APK="${1:-}" ;;
            --messenger-dir) shift; MESSENGER_DIR="${1:-}" ;;
            --port) shift; PORTAL_IP="${1:-}" ;;
            -h|--help) usage; exit 0 ;;
            *) die "Unknown option: $1 (use --help)" ;;
        esac
        shift
    done

    PHASES="$(printf '%s' "$PHASES" | tr -d '[:space:]')"
    case "$PHASES" in
        ''|*[!0-9,]*) die "--phases must be a comma-separated list of 1..5, got '$PHASES'" ;;
    esac
    local tok
    for tok in $(printf '%s' "$PHASES" | tr ',' ' '); do
        case "$tok" in
            1|2|3|4|5) : ;;
            *) die "--phases: unknown phase '$tok'. Known phases: 1,2,3,4,5" ;;
        esac
    done
    case "$ATTEMPTS" in
        ''|*[!0-9]*) die "--attempts must be a number, got '$ATTEMPTS'" ;;
    esac
    [ -f "$PROVISIONER" ] || die "Provisioner not found: $PROVISIONER"
    [ -f "$ROOT/tools/ExtractApkCert.class" ] || die "tools/ExtractApkCert.class is missing."
}

print_plan() {
    printf 'Portal fingerprint required:\n  %s\n' "$TARGET_FINGERPRINT"
    printf 'Phases: %s\n' "$PHASES"
    printf 'Attempts: %s\n' "$ATTEMPTS"
    printf 'Tool root: %s\n' "$TOOLROOT"
    if [ -n "$SERIAL" ]; then
        printf 'Serial: %s\n' "$SERIAL"
    else
        printf 'Serial: (auto-detect)\n'
    fi
    local dir
    dir="$(find_stack_dir)" || true
    [ -n "$dir" ] && printf 'Stack dir: %s\n' "$dir" || printf 'Stack dir: (none found)\n'
    [ -n "$dir" ] || return 0
    printf '  GMS: %s\n' "$(newest_gms "$dir" || printf '(missing)')"
    printf '  GSF: %s\n' "$(newest_file "$dir" 'com.google.android.gsf_*.apk' 1 || printf '(missing)')"
    printf '  GSF login: %s\n' "$(newest_file "$dir" 'com.google.android.gsf.login_*.apk' 1 || printf '(missing)')"
    printf '  Play Store: %s\n' "$(newest_file "$dir" 'com.android.vending_*.apkm' || printf '(missing)')"
    if [ -n "$MESSENGER_APK" ]; then
        printf '  Messenger: %s\n' "$MESSENGER_APK"
    else
        printf '  Messenger: (supply with --messenger-apk; install skipped otherwise)\n'
    fi
}

main() {
    parse_args "$@"

    resolve_adb
    resolve_python
    if phase_selected 5 || phase_selected 1 || phase_selected 3; then
        resolve_simpleperf
    fi
    if phase_selected 5; then
        resolve_java
        resolve_apksig
    fi

    if [ "$DRY_RUN" = 1 ]; then
        print_plan
        printf '\nDry run complete; nothing changed.\n'
        exit 0
    fi

    if [ "$ASSUME_YES" != 1 ]; then
        if [ ! -r /dev/tty ]; then
            printf 'No terminal for the risk confirmation. Re-run with --yes to acknowledge.\n'
            exit 0
        fi
        confirm_risk || { printf '\nExiting at your request. Nothing was changed.\n'; exit 0; }
    fi

    local ran="" n
    for n in 1 2 3 4 5; do
        if phase_selected "$n"; then
            new_log_dir
            case "$n" in
                1) phase1 ;;
                2) phase2 ;;
                3) phase3 ;;
                4) phase4 ;;
                5) phase5 ;;
            esac || exit 1
            ran="$ran $n"
        else
            case "$n" in
                1) phase "Phase 1 - root exploit + TCP 5555 recovery channel" ;;
                2) phase "Phase 2 - install the real Google stack (no stub)" ;;
                3) phase "Phase 3 - grant the Google apps their signature|privileged permissions" ;;
                4) phase "Phase 4 - allow Play Store installs + verify Google Services" ;;
                5) phase "Phase 5 - genuine Messenger (no rename/re-sign workaround)" ;;
            esac
            printf '%s[Skipped]%s\n' "$C_DIM" "$C_RESET"
        fi
    done

    printf '\n%sPORTAL_PROVISION_OK phases=%s%s\n' "$C_GREEN" "$(printf '%s' "$ran" | tr ' ' ',' | sed 's/^,//')" "$C_RESET"
    if [ "$(printf '%s' "$ran" | wc -w | tr -d ' ')" = "5" ]; then
        done_box "Done!  Your Portal has been opened!"
    else
        printf 'Stopped after phase(s)%s. Re-run with --phases 1,2,3,4,5 for the full setup.\n' "$ran"
    fi
}

main "$@"
