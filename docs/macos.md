# OpenPortal on macOS and Linux

`OpenPortal.sh` is a bash port of `OpenPortal.ps1`. It performs the same five
phases against a first-generation Meta Portal (codename `aloha`, Android 9):

1. root exploit + persistent wireless ADB on TCP 5555
2. install Google Services Framework, Google Account Manager, Google Play
   Services, and the Play Store
3. grant the Google apps the signature/privileged permissions they need
4. disable Meta's app verifier and verify the grants
5. patch presence's past signatures and install the genuine Messenger

It is not a firmware flash and does not unlock the bootloader.

## Firmware requirement

The bundled exploit payload is built for exactly one build:

```
Facebook/aloha_prod/aloha:9/PKQ1.191202.001/1041515800015050:user/prod-keys
```

The script reads `ro.build.fingerprint` and refuses phases 1, 3, and 5 on any
other build. Phase 2 can still install the Google stack on such a build, but
phase 4 cannot pass without phase 3's grant, and phase 3 needs the exploit.
Check the fingerprint on arrival before planning anything:

```bash
adb shell getprop ro.build.fingerprint
```

## Patched firmware

Builds at or after `1041552900018050` (kernel built 2026-10-29 or later) carry
the GhostLock fix, `3bfdc63936dd` in `remove_waiter()` (CVE-2026-43499). The
exploit cannot land on them, and corrected offsets do not help. Confirmed by
the upstream maintainer on
[jxlarrea/portal-root-kiosk-satellite#44](https://github.com/jxlarrea/portal-root-kiosk-satellite/issues/44).

Observed on a `Portal+` with build `1041552900018050`:

- `provision_portal.py --status` prints `TARGET_UNSUPPORTED`
- `./OpenPortal.sh --phases 1` exits 1 before the exploit runs
- `ro.build.version.security_patch` is `2019-08-01`, so the framework is
  unpatched even though the kernel is

Experimental alternative to the kernel exploit: `tools/zygote-probe/` builds an
APK whose native payload runs through the `hidden_api_blacklist_exemptions`
zygote injection (CVE-2024-31317), which is still present because the framework
security patch is `2019-08-01`.

Measured on a `Portal+`, build `1041552900018050`:

- injection works: a payload in the app's `lib/arm64-v8a/` runs as
  `u:r:system_app:s0`, UID 1000, with `--seinfo=platform`
- it can read `/data/system/packages.xml`
- it cannot write it: SELinux allows app domains only `read getattr` on
  `system_data_file`; only `system_server` and daemons hold `write`
- it cannot write `/data/system` or `/data/local/tmp`

So this does not grant Google apps their privileged permissions. Treat it as a
research tool, not a provisioning path.


## Requirements

- macOS or Linux
- `adb`: `brew install --cask android-platform-tools`
- `python3` 3.9 or newer: `brew install python`
- Java, only for phase 5: `brew install temurin`
- A USB-C cable that carries data, not a charge-only cable
- Wi-Fi on the Portal. The exploit's recovery channel uses the Portal's
  network address.
- ADB enabled on the Portal: `Settings -> Debug -> ADB Enabled`, then tap
  **Allow** on the debugging prompt.

`simpleperf` is downloaded into `deps/` and verified by size and SHA-256.
`apksig.jar` is taken from an installed Android SDK build-tools directory when
present, otherwise downloaded into `deps/`.

## Google app files

Place the same four files described in `Readme.md` in `stack/`:

- `com.google.android.gms_<version>...apk`
- `com.google.android.gsf_<version>...apk`
- `com.google.android.gsf.login_<version>...apk`
- `com.android.vending_<version>...apkm`

The Play Store must be the `.apkm` bundle. The script unpacks it and installs
`base.apk`, `split_config.arm64_v8a.apk`, and `split_config.en.apk` when
present.

Messenger is optional. Supply a genuine `com.facebook.orca` APK or `.xapk`
with `--messenger-apk`, or place it in `stack/`, `messenger/`, or
`~/Downloads`. The Windows `apkeep.exe` is not used.

## Usage

```bash
./OpenPortal.sh --dry-run          # resolve tools and inputs, change nothing
./OpenPortal.sh                    # all five phases, with prompts
./OpenPortal.sh --yes              # no prompts, acknowledgement assumed
./OpenPortal.sh --phases 1,2,3,4   # Play Store only, no Messenger
./OpenPortal.sh --serial 818PGA02P1200D15
./OpenPortal.sh --messenger-apk ~/Downloads/com.facebook.orca.apk
./OpenPortal.sh --skip-messenger   # apply the patch, do not install
```

Logs go to `logs/<timestamp>/`, including `provisioner.log` and, on failure,
`error.log`.

## Recovery

ADB does not survive reboots on stock firmware. After any reboot:

1. On the Portal: `Settings -> Debug -> ADB Enabled`.
2. Tap **Allow** if prompted.
3. If USB still does not reconnect: `adb -d tcpip 5555`.

If phase 3 leaves the Portal boot-looping, recover over the wireless channel:

```bash
adb connect <portal-ip>:5555
python3 portal-root-kiosk-satellite-main/tools/provision_portal.py \
    --serial <portal-ip>:5555 --permission-grants-restore --skip-build
```

`--permission-grants-restore` restores the pristine `packages.xml`, which
removes the framework and presence signature injections.

## Risks

The upstream tool is exploit-based. A brick, boot loop, or unrecoverable error
is possible. Both OpenPortal and the bundled `portal-root-kiosk-satellite`
project carry the same warning. Firmware mismatch is the most common failure,
and this port cannot fix it.
