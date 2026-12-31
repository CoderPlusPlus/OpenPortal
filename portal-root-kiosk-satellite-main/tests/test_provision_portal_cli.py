from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from provision_portal import (  # noqa: E402
    ADB_AUTH_TIMEOUT_BACKUP_REMOTE,
    ADB_ENABLED_SETTING,
    ADB_FRAMEWORK_BOOT_INSTALLED_REMOTE,
    COREPATTERN_ARMED_MARKER,
    COREPATTERN_PIDOF_ATTEMPTS,
    KIOSK_RELEASE_DOWNLOAD_PREFIX,
    REMOTE_WIPE_COMPONENTS,
    SCREEN_COUNTDOWN_SECONDS,
    SCREEN_STEPS,
    WIRELESS_ADB_INSTALLED_REMOTE,
    PortalProvisioner,
    ProvisionError,
    android_build_environment,
    build,
    bundled_simpleperf_path,
    is_tcp_serial,
    main,
    parse_args,
)
from meta_debloat_components import (  # noqa: E402
    DEBLOAT_COMPONENT_NAMES,
    PORTAL_PLUS_ALOHA_SAFE_COMPONENT_NAMES,
)
from portal_targets import TARGETS  # noqa: E402


class SerialTransportTest(unittest.TestCase):
    def test_tcp_serials_use_connect_and_disconnect(self) -> None:
        for serial in ("192.0.2.1:5555", "192.168.1.72", "portal.local"):
            with self.subTest(serial=serial):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = PortalProvisioner(
                        serial, 1, pathlib.Path(temporary)
                    )
                    self.assertTrue(provisioner._serial_is_explicit_tcp)
                    ready = subprocess.CompletedProcess([], 0, stdout="1\n")
                    with mock.patch.object(
                        PortalProvisioner, "run", return_value=ready
                    ) as run:
                        provisioner.connect(wait_seconds=5)

                commands = [call.args[0] for call in run.call_args_list]
                disconnect = ["adb", "disconnect", serial]
                connect = ["adb", "connect", serial]
                self.assertIn(disconnect, commands)
                self.assertIn(connect, commands)
                self.assertLess(
                    commands.index(disconnect), commands.index(connect)
                )

    def test_usb_and_mdns_serials_skip_explicit_transport(self) -> None:
        for serial in ("818PGA02P1200D15", "adb-XXXX._adb-tls-connect._tcp"):
            with self.subTest(serial=serial):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = PortalProvisioner(
                        serial, 1, pathlib.Path(temporary)
                    )
                    self.assertFalse(provisioner._serial_is_explicit_tcp)
                    ready = subprocess.CompletedProcess([], 0, stdout="1\n")
                    with mock.patch.object(
                        PortalProvisioner, "run", return_value=ready
                    ) as run:
                        provisioner.connect(wait_seconds=5)

                commands = [call.args[0] for call in run.call_args_list]
                self.assertFalse(
                    [
                        command
                        for command in commands
                        if "connect" in command or "disconnect" in command
                    ],
                    commands,
                )

    def test_connect_restarts_a_stuck_adb_server_once(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "818PGA02P1200D15", 1, pathlib.Path(temporary)
            )
            clock = [0.0]
            commands: list[list[str]] = []

            def fake_run(args, timeout=None, check=False):
                commands.append(list(args))
                if args[-1] in ("kill-server", "start-server"):
                    return subprocess.CompletedProcess(args, 0, stdout="")
                if clock[0] < 120:
                    return subprocess.CompletedProcess(args, 1, stdout="")
                return subprocess.CompletedProcess(args, 0, stdout="1\n")

            def fake_sleep(seconds: float) -> None:
                clock[0] += seconds

            with mock.patch.object(
                PortalProvisioner, "run", side_effect=fake_run
            ), mock.patch(
                "time.monotonic", side_effect=lambda: clock[0]
            ), mock.patch("time.sleep", side_effect=fake_sleep):
                provisioner.connect(wait_seconds=300)

        resets = [
            command for command in commands if command[-1] == "kill-server"
        ]
        self.assertEqual(len(resets), 1, commands)
        self.assertLess(
            commands.index(["adb", "kill-server"]),
            commands.index(["adb", "start-server"]),
        )


class TcpSerialTest(unittest.TestCase):
    def test_network_targets_are_recognised(self) -> None:
        for serial in (
            "192.0.2.1:5555",
            "192.168.1.72",
            "portal.local",
            "portal.example.com:5555",
        ):
            with self.subTest(serial=serial):
                self.assertTrue(is_tcp_serial(serial))

    def test_usb_and_mdns_serials_are_not_network_targets(self) -> None:
        for serial in (
            "818PGA02P1200D15",
            "emulator-5554",
            "adb-XXXX._adb-tls-connect._tcp",
            "adb-XXXX._adb-tls-pairing._tcp",
        ):
            with self.subTest(serial=serial):
                self.assertFalse(is_tcp_serial(serial))


class PersistentWirelessAdbCliTest(unittest.TestCase):
    def test_standalone_flag_does_not_enable_the_default_audio_action(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--persistent-wireless-adb"],
        ):
            arguments = parse_args()

        self.assertTrue(arguments.persistent_wireless_adb)
        self.assertFalse(arguments.audio)

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
            )
            self.assertEqual(
                provisioner.requested_actions(),
                {
                    "persistent_wireless_adb": True,
                    "disable_adb_auth_timeout": True,
                },
            )
            self.assertTrue(provisioner.privileged_requested())

    def test_cli_pairs_persistent_wireless_adb_with_non_expiring_auth(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--persistent-wireless-adb"],
        ):
            arguments = parse_args()

        self.assertTrue(arguments.disable_adb_auth_timeout)

    def test_persistent_wireless_adb_rejects_timeout_restore(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            [
                "provision_portal.py",
                "--persistent-wireless-adb",
                "--restore-adb-auth-timeout",
            ],
        ):
            with self.assertRaises(SystemExit):
                parse_args()

    def test_every_target_installs_adb_framework_boot_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            for target in TARGETS:
                with self.subTest(target=target.key):
                    provisioner = PortalProvisioner(
                        "192.0.2.1:5555",
                        1,
                        pathlib.Path(temporary),
                        persistent_wireless_adb=True,
                    )
                    provisioner.target = target
                    self.assertTrue(
                        provisioner.adb_framework_boot_install_requested()
                    )
                    self.assertTrue(provisioner.needs_uid1000_payload())
                    provisioner.adb_framework_boot_configured = True
                    self.assertFalse(
                        provisioner.adb_framework_boot_install_requested()
                    )
                    self.assertFalse(provisioner.needs_uid1000_payload())

    def test_android9_internal_bootstrap_keeps_wireless_and_uid1000_phases_split(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            wireless = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                wireless_adb_only=True,
            )
            framework = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                adb_framework_only=True,
            )
            self.assertFalse(
                wireless.adb_framework_boot_persistence_requested()
            )
            self.assertTrue(
                framework.adb_framework_boot_persistence_requested()
            )
            self.assertTrue(framework.privileged_requested())

    def test_only_the_runs_with_later_work_keep_the_bootstrap_split(self) -> None:
        cases = (
            {"persistent_wireless_adb": True},
            {},
        )
        for options in cases:
            with self.subTest(options=options):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = PortalProvisioner(
                        "192.0.2.1:5555",
                        1,
                        pathlib.Path(temporary),
                        **options,
                    )
                    self.assertFalse(
                        provisioner.later_bootstrap_action_requested()
                    )
        for options in (
            {"audio": True},
            {"device_owner": True},
            {"disable_updates": True},
            {"remove_meta_accounts": True},
            {"debloat": True},
            {"block_remote_wipe": True},
            {"optimize_presence": True},
            {"presence_fps_cap": 15},
            {"ota_prep": True},
            {"permission_grants": True},
        ):
            with self.subTest(options=options):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = PortalProvisioner(
                        "192.0.2.1:5555",
                        1,
                        pathlib.Path(temporary),
                        **options,
                    )
                    self.assertTrue(
                        provisioner.later_bootstrap_action_requested()
                    )

    def test_the_wireless_only_half_counts_as_part_of_the_bootstrap_split(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                wireless_adb_only=True,
            )
            self.assertTrue(provisioner.later_bootstrap_action_requested())

    def test_the_wireless_adb_install_follows_an_explicit_request(self) -> None:
        cases = (
            ({"persistent_wireless_adb": True}, True),
            ({"audio": True}, True),
            ({"persistent_wireless_adb": True, "ota_prep": True}, True),
            ({"persistent_wireless_adb": True, "permission_grants": True}, True),
            ({"ota_prep": True}, False),
            ({"permission_grants": True}, False),
            (
                {"persistent_wireless_adb": True, "adb_framework_only": True},
                False,
            ),
        )
        for options, expected in cases:
            with self.subTest(options=options):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = PortalProvisioner(
                        "192.0.2.1:5555",
                        1,
                        pathlib.Path(temporary),
                        **options,
                    )
                    self.assertEqual(
                        provisioner.persistent_wireless_adb_install_requested(
                            ""
                        ),
                        expected,
                    )
                    self.assertFalse(
                        provisioner.persistent_wireless_adb_install_requested(
                            "5555"
                        )
                    )

    def test_a_fresh_phase_1_run_does_its_own_bootstrap_in_one_cycle(self) -> None:
        boot_before = "11111111-1111-1111-1111-111111111111"
        boot_after = "22222222-2222-2222-2222-222222222222"
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "818PGA02P1200D15",
                1,
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
                screen_package="dev.portal.setupscreen",
            )
            target = next(
                target
                for target in TARGETS
                if target.key == "portal-plus-aloha-1041552900018050"
            )
            boot_ids = [boot_before, boot_after, boot_after]
            output = io.StringIO()

            def adb_run(arguments, timeout=None, check=False):
                if arguments[:3] == [
                    "shell",
                    "cat",
                    "/proc/sys/kernel/random/boot_id",
                ]:
                    return subprocess.CompletedProcess(
                        arguments, 0, boot_ids.pop(0) + "\n"
                    )
                if arguments[1:3] == ["test", "-f"]:
                    return subprocess.CompletedProcess(arguments, 1, "")
                return subprocess.CompletedProcess(arguments, 0, "")

            def install_payload() -> None:
                provisioner.uid1000_runtime_apk_remote = (
                    "/data/app/dev.portal.uid1000runtime-1/base.apk"
                )
                provisioner.uid1000_runtime_library_remote = (
                    "/data/app/dev.portal.uid1000runtime-1/lib/arm64/"
                    "libportal_uid1000_watch.so"
                )
                provisioner.uid1000_runtime_package_installed = True

            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(provisioner, "stage"),
                mock.patch("provision_portal.build"),
                mock.patch.object(
                    provisioner, "install_corepattern_runner"
                ) as runner,
                mock.patch.object(
                    provisioner,
                    "wait_corepattern_helper",
                    return_value=(True, "ok"),
                ),
                mock.patch.object(
                    provisioner,
                    "install_uid1000_runtime_payload",
                    side_effect=install_payload,
                ) as install,
                mock.patch.object(provisioner, "prepare_camera_light_install"),
                mock.patch.object(
                    provisioner, "disable_adb_authorization_timeout"
                ),
                mock.patch.object(provisioner, "verify_requested_state"),
                mock.patch.object(provisioner, "write_state"),
                mock.patch.object(
                    provisioner, "reboot_device"
                ) as reboot_device,
                mock.patch.object(
                    provisioner,
                    "connect_after_reboot",
                    return_value=boot_after,
                ),
                mock.patch.object(provisioner, "push_text_atomic") as push,
                mock.patch("provision_portal.PortalProvisioner") as nested,
                mock.patch.dict(os.environ),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", output),
            ):
                os.environ.pop("PORTAL_SKIP_CLEAN_BOOT", None)
                provisioner.target = target
                provisioner.provision()

            nested.assert_not_called()
            self.assertEqual(reboot_device.call_count, 3)
            install.assert_called_once_with()
            names, lines = runner.call_args.args
            self.assertEqual(names, ["persistent_wireless_adb"])
            self.assertIn(
                "runcon u:r:init:s0 /system/bin/setprop "
                "persist.adb.tcp.port 5555",
                lines,
            )
            self.assertIn("/data/local/tmp/portal-adb-boot property", lines)
            self.assertTrue(
                any("portal-adb-boot hook" in line for line in lines), lines
            )
            remotes = [call.args[1] for call in push.call_args_list]
            self.assertIn(WIRELESS_ADB_INSTALLED_REMOTE, remotes)
            self.assertIn(ADB_FRAMEWORK_BOOT_INSTALLED_REMOTE, remotes)
            self.assertEqual(
                provisioner.clean_boot_countdown_reason(),
                "Loading the exploit. The Portal will restart three times.",
            )

    def test_a_followup_run_still_spawns_both_bootstraps(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "818PGA02P1200D15",
                1,
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
                audio=True,
                skip_build=True,
                screen_package="dev.portal.setupscreen",
            )
            target = next(
                target
                for target in TARGETS
                if target.key == "portal-tv-ripley-2041515800015050"
            )
            output = io.StringIO()

            def adb_run(arguments, timeout=None, check=False):
                if arguments[1:4] == ["getprop", "persist.adb.tcp.port"]:
                    return subprocess.CompletedProcess(arguments, 0, "5555\n")
                if arguments[1:3] == ["test", "-f"]:
                    return subprocess.CompletedProcess(arguments, 1, "")
                return subprocess.CompletedProcess(arguments, 0, "")

            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(
                    provisioner,
                    "adb_framework_boot_preflight",
                    side_effect=[False, True],
                ),
                mock.patch.object(
                    provisioner, "audio_preflight", return_value=True
                ),
                mock.patch.object(
                    provisioner, "disable_adb_authorization_timeout"
                ),
                mock.patch.object(provisioner, "verify_across_two_reboots"),
                mock.patch.object(provisioner, "write_state"),
                mock.patch("provision_portal.PortalProvisioner") as nested,
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.target = target
                provisioner.provision()

            self.assertEqual(
                [
                    call.kwargs.get("wireless_adb_only")
                    for call in nested.call_args_list
                ],
                [True, None],
            )
            self.assertEqual(
                [
                    call.kwargs.get("adb_framework_only")
                    for call in nested.call_args_list
                ],
                [None, True],
            )

    def test_a_permission_grants_run_still_spawns_the_framework_bootstrap(
        self,
    ) -> None:
        boot_before = "11111111-1111-1111-1111-111111111111"
        boot_after = "22222222-2222-2222-2222-222222222222"
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "818PGA02P1200D15",
                1,
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
                permission_grants=True,
                skip_build=True,
                screen_package="dev.portal.setupscreen",
            )
            target = next(
                target
                for target in TARGETS
                if target.key == "portal-plus-aloha-1041552900018050"
            )
            boot_ids = [boot_before, boot_after]
            output = io.StringIO()

            def adb_run(arguments, timeout=None, check=False):
                if arguments[:3] == [
                    "shell",
                    "cat",
                    "/proc/sys/kernel/random/boot_id",
                ]:
                    return subprocess.CompletedProcess(
                        arguments, 0, boot_ids.pop(0) + "\n"
                    )
                if arguments[1:3] == ["test", "-f"]:
                    return subprocess.CompletedProcess(arguments, 1, "")
                return subprocess.CompletedProcess(arguments, 0, "")

            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(provisioner, "stage"),
                mock.patch.object(
                    provisioner,
                    "adb_framework_boot_preflight",
                    side_effect=[False, True],
                ),
                mock.patch.object(provisioner, "install_corepattern_runner"),
                mock.patch.object(
                    provisioner,
                    "wait_corepattern_helper",
                    return_value=(True, "ok"),
                ),
                mock.patch.object(
                    provisioner, "disable_adb_authorization_timeout"
                ),
                mock.patch.object(provisioner, "write_state"),
                mock.patch.object(provisioner, "reboot_device"),
                mock.patch.object(
                    provisioner,
                    "connect_after_reboot",
                    return_value=boot_after,
                ),
                mock.patch.object(
                    provisioner, "verify_across_two_reboots"
                ) as verify,
                mock.patch("provision_portal.PortalProvisioner") as nested,
                mock.patch.dict(os.environ),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", output),
            ):
                os.environ.pop("PORTAL_SKIP_CLEAN_BOOT", None)
                provisioner.target = target
                provisioner.provision()

            self.assertEqual(len(nested.call_args_list), 1)
            self.assertTrue(
                nested.call_args_list[0].kwargs.get("adb_framework_only")
            )
            self.assertIsNone(
                nested.call_args_list[0].kwargs.get("wireless_adb_only")
            )
            self.assertTrue(provisioner.adb_framework_boot_configured)
            verify.assert_called_once_with(first_boot=boot_after)

    def test_a_ghostlock_phase_1_run_sets_all_bootstrap_environment_in_one_pass(
        self,
    ) -> None:
        boot_before = "33333333-3333-3333-3333-333333333333"
        boot_after = "44444444-4444-4444-4444-444444444444"
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
                skip_build=True,
                screen_package="dev.portal.setupscreen",
            )
            target = next(
                target
                for target in TARGETS
                if target.key == "portal-10-omni-3051355900018050"
            )
            boot_ids = [boot_before, boot_after]
            output = io.StringIO()
            exploit_commands: list[list[str]] = []

            class FakeProcess:
                def __init__(
                    self, arguments, stdout=None, stderr=None, bufsize=0
                ):
                    exploit_commands.append(list(arguments))
                    self.stdout = tempfile.TemporaryFile()
                    for marker in (
                        "wireless ADB persistence install ok=1",
                        "UID1000 ADB framework boot config ok=1",
                        "UID1000 camera LED helper install ok=1",
                        "Battery ART boot hook ok=1",
                    ):
                        self.stdout.write((marker + "\n").encode())
                    self.stdout.flush()
                    self.stdout.seek(0)

                def poll(self):
                    return 0

                def terminate(self):
                    pass

                def wait(self, timeout=None):
                    return 0

                def kill(self):
                    pass

            def adb_run(arguments, timeout=None, check=False):
                if arguments[:3] == [
                    "shell",
                    "cat",
                    "/proc/sys/kernel/random/boot_id",
                ]:
                    return subprocess.CompletedProcess(
                        arguments, 0, boot_ids.pop(0) + "\n"
                    )
                if arguments[1:2] == ["test"]:
                    return subprocess.CompletedProcess(arguments, 1, "")
                return subprocess.CompletedProcess(arguments, 0, "")

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(provisioner, "connect"))
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "verify_target", return_value=target
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "adb_run", side_effect=adb_run
                    )
                )
                stack.enter_context(mock.patch.object(provisioner, "stage"))
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "kaslr_base", return_value=0x1000
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "memstart", return_value=0x2000
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "validate_uid1000_payload"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "prepare_camera_light_install"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "prepare_exploit_sentinel"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "uninstall_exploit_sentinel"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "disable_adb_authorization_timeout"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "verify_requested_state"
                    )
                )
                stack.enter_context(
                    mock.patch.object(provisioner, "write_state")
                )
                stack.enter_context(
                    mock.patch.object(provisioner, "reboot_device")
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner,
                        "connect_after_reboot",
                        return_value=boot_after,
                    )
                )
                push = stack.enter_context(
                    mock.patch.object(provisioner, "push_text_atomic")
                )
                stack.enter_context(
                    mock.patch(
                        "provision_portal.subprocess.Popen", FakeProcess
                    )
                )
                nested = stack.enter_context(
                    mock.patch("provision_portal.PortalProvisioner")
                )
                stack.enter_context(mock.patch.dict(os.environ))
                stack.enter_context(
                    mock.patch("provision_portal.time.sleep")
                )
                stack.enter_context(mock.patch.object(sys, "stdout", output))
                os.environ.pop("PORTAL_SKIP_CLEAN_BOOT", None)
                provisioner.target = target
                provisioner.provision()

            nested.assert_not_called()
            self.assertEqual(len(exploit_commands), 1)
            exploit = exploit_commands[0][-1]
            self.assertIn("GHOSTLOCK_ENABLE_WIRELESS_ADB=1", exploit)
            self.assertIn("GHOSTLOCK_UID1000_WIRELESS_ADB=1", exploit)
            self.assertIn("GHOSTLOCK_UID1000_ADB_FRAMEWORK=1", exploit)
            remotes = [call.args[1] for call in push.call_args_list]
            self.assertIn(WIRELESS_ADB_INSTALLED_REMOTE, remotes)
            self.assertIn(ADB_FRAMEWORK_BOOT_INSTALLED_REMOTE, remotes)

    def test_a_ghostlock_grant_run_completes_on_the_direct_edit_marker(
        self,
    ) -> None:
        boot_before = "55555555-5555-5555-5555-555555555555"
        boot_after = "66666666-6666-6666-6666-666666666666"
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                skip_build=True,
            )
            target = next(
                target
                for target in TARGETS
                if target.key == "portal-go-terry-5051355900018050"
            )
            output = io.StringIO()
            states: list[str] = []

            class FakeProcess:
                def __init__(
                    self, arguments, stdout=None, stderr=None, bufsize=0
                ):
                    self.stdout = tempfile.TemporaryFile()
                    self.stdout.write(
                        b"UID1000 permission grants action ok=1\n"
                    )
                    self.stdout.flush()
                    self.stdout.seek(0)

                def poll(self):
                    return 0

                def terminate(self):
                    pass

                def wait(self, timeout=None):
                    return 0

                def kill(self):
                    pass

            def adb_run(arguments, timeout=None, check=False):
                if arguments[:3] == [
                    "shell",
                    "cat",
                    "/proc/sys/kernel/random/boot_id",
                ]:
                    return subprocess.CompletedProcess(
                        arguments, 0, boot_before + "\n"
                    )
                if arguments[1:2] == ["pidof"]:
                    return subprocess.CompletedProcess(arguments, 0, "1234\n")
                if arguments[1:2] == ["stat"]:
                    return subprocess.CompletedProcess(arguments, 0, "1000\n")
                if arguments[1:2] == ["test"]:
                    return subprocess.CompletedProcess(arguments, 1, "")
                return subprocess.CompletedProcess(arguments, 0, "")

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(provisioner, "connect"))
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "verify_target", return_value=target
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "adb_run", side_effect=adb_run
                    )
                )
                stack.enter_context(mock.patch.object(provisioner, "stage"))
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "kaslr_base", return_value=0x1000
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "memstart", return_value=0x2000
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "prepare_exploit_sentinel"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "uninstall_exploit_sentinel"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner,
                        "write_state",
                        side_effect=lambda status, *rest: states.append(status),
                    )
                )
                stack.enter_context(
                    mock.patch.object(provisioner, "reboot_device")
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner,
                        "connect_after_reboot",
                        return_value=boot_after,
                    )
                )
                stack.enter_context(
                    mock.patch(
                        "provision_portal.subprocess.Popen", FakeProcess
                    )
                )
                nested = stack.enter_context(
                    mock.patch("provision_portal.PortalProvisioner")
                )
                stack.enter_context(mock.patch.dict(os.environ))
                stack.enter_context(
                    mock.patch("provision_portal.time.sleep")
                )
                stack.enter_context(mock.patch.object(sys, "stdout", output))
                os.environ.pop("PORTAL_SKIP_CLEAN_BOOT", None)
                provisioner.target = target
                provisioner.provision()

            nested.assert_not_called()
            text = output.getvalue()
            self.assertIn(
                "NATIVE_ACTIONS_OK actions=permission_grants_action", text
            )
            self.assertIn("PERMISSION_GRANTS_INSTALLED", text)
            self.assertEqual(states, ["pending", "complete"])

    def test_a_ghostlock_grant_dump_run_keeps_the_system_server_credential(
        self,
    ) -> None:
        boot_before = "99999999-9999-9999-9999-999999999999"
        boot_after = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                permission_grants_dump=True,
                skip_build=True,
            )
            target = next(
                target
                for target in TARGETS
                if target.key == "portal-go-terry-5051355900018050"
            )
            output = io.StringIO()
            exploit_commands: list[list[str]] = []

            class FakeProcess:
                def __init__(
                    self, arguments, stdout=None, stderr=None, bufsize=0
                ):
                    exploit_commands.append(list(arguments))
                    self.stdout = tempfile.TemporaryFile()
                    self.stdout.write(
                        b"UID1000 permission grants action ok=1\n"
                    )
                    self.stdout.flush()
                    self.stdout.seek(0)

                def poll(self):
                    return 0

                def terminate(self):
                    pass

                def wait(self, timeout=None):
                    return 0

                def kill(self):
                    pass

            def adb_run(arguments, timeout=None, check=False):
                if arguments[:3] == [
                    "shell",
                    "cat",
                    "/proc/sys/kernel/random/boot_id",
                ]:
                    return subprocess.CompletedProcess(
                        arguments, 0, boot_before + "\n"
                    )
                if arguments[1:2] == ["pidof"]:
                    return subprocess.CompletedProcess(arguments, 0, "1234\n")
                if arguments[1:2] == ["stat"]:
                    return subprocess.CompletedProcess(arguments, 0, "1000\n")
                if arguments[1:2] == ["test"]:
                    return subprocess.CompletedProcess(arguments, 1, "")
                return subprocess.CompletedProcess(arguments, 0, "")

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(provisioner, "connect"))
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "verify_target", return_value=target
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "adb_run", side_effect=adb_run
                    )
                )
                stack.enter_context(mock.patch.object(provisioner, "stage"))
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "kaslr_base", return_value=0x1000
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "memstart", return_value=0x2000
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "prepare_exploit_sentinel"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "uninstall_exploit_sentinel"
                    )
                )
                stack.enter_context(
                    mock.patch.object(provisioner, "write_state")
                )
                stack.enter_context(
                    mock.patch.object(provisioner, "reboot_device")
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner,
                        "connect_after_reboot",
                        return_value=boot_after,
                    )
                )
                stack.enter_context(
                    mock.patch(
                        "provision_portal.subprocess.Popen", FakeProcess
                    )
                )
                nested = stack.enter_context(
                    mock.patch("provision_portal.PortalProvisioner")
                )
                stack.enter_context(mock.patch.dict(os.environ))
                stack.enter_context(
                    mock.patch("provision_portal.time.sleep")
                )
                stack.enter_context(mock.patch.object(sys, "stdout", output))
                os.environ.pop("PORTAL_SKIP_CLEAN_BOOT", None)
                provisioner.target = target
                provisioner.provision()

            nested.assert_not_called()
            self.assertEqual(len(exploit_commands), 1)
            exploit = exploit_commands[0][-1]
            self.assertIn("GHOSTLOCK_PERMISSION_GRANTS_DUMP=1", exploit)
            self.assertIn("GHOSTLOCK_ACTION_CREDENTIAL_PID=1234", exploit)
            self.assertIn("GHOSTLOCK_ACTION_EXPECT_UID=1000", exploit)
            self.assertIn("PERMISSION_GRANTS_DUMPED", output.getvalue())

    def test_a_ghostlock_grant_run_with_both_flags_asks_for_both_actions(
        self,
    ) -> None:
        boot_before = "99999999-9999-9999-9999-999999999999"
        boot_after = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                permission_grants_dump=True,
                permission_grants_restore=True,
                skip_build=True,
            )
            target = next(
                target
                for target in TARGETS
                if target.key == "portal-go-terry-5051355900018050"
            )
            output = io.StringIO()
            exploit_commands: list[list[str]] = []

            class FakeProcess:
                def __init__(
                    self, arguments, stdout=None, stderr=None, bufsize=0
                ):
                    exploit_commands.append(list(arguments))
                    self.stdout = tempfile.TemporaryFile()
                    self.stdout.write(
                        b"UID1000 permission grants action ok=1\n"
                    )
                    self.stdout.flush()
                    self.stdout.seek(0)

                def poll(self):
                    return 0

                def terminate(self):
                    pass

                def wait(self, timeout=None):
                    return 0

                def kill(self):
                    pass

            def adb_run(arguments, timeout=None, check=False):
                if arguments[:3] == [
                    "shell",
                    "cat",
                    "/proc/sys/kernel/random/boot_id",
                ]:
                    return subprocess.CompletedProcess(
                        arguments, 0, boot_before + "\n"
                    )
                if arguments[1:2] == ["pidof"]:
                    return subprocess.CompletedProcess(arguments, 0, "1234\n")
                if arguments[1:2] == ["stat"]:
                    return subprocess.CompletedProcess(arguments, 0, "1000\n")
                if arguments[1:2] == ["test"]:
                    return subprocess.CompletedProcess(arguments, 1, "")
                return subprocess.CompletedProcess(arguments, 0, "")

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(provisioner, "connect"))
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "verify_target", return_value=target
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "adb_run", side_effect=adb_run
                    )
                )
                stack.enter_context(mock.patch.object(provisioner, "stage"))
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "kaslr_base", return_value=0x1000
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "memstart", return_value=0x2000
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "prepare_exploit_sentinel"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "uninstall_exploit_sentinel"
                    )
                )
                stack.enter_context(
                    mock.patch.object(provisioner, "write_state")
                )
                stack.enter_context(
                    mock.patch.object(provisioner, "reboot_device")
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner,
                        "connect_after_reboot",
                        return_value=boot_after,
                    )
                )
                stack.enter_context(
                    mock.patch(
                        "provision_portal.subprocess.Popen", FakeProcess
                    )
                )
                nested = stack.enter_context(
                    mock.patch("provision_portal.PortalProvisioner")
                )
                stack.enter_context(mock.patch.dict(os.environ))
                stack.enter_context(
                    mock.patch("provision_portal.time.sleep")
                )
                stack.enter_context(mock.patch.object(sys, "stdout", output))
                os.environ.pop("PORTAL_SKIP_CLEAN_BOOT", None)
                provisioner.target = target
                provisioner.provision()

            nested.assert_not_called()
            self.assertEqual(len(exploit_commands), 1)
            exploit = exploit_commands[0][-1]
            self.assertIn("GHOSTLOCK_PERMISSION_GRANTS_DUMP=1", exploit)
            self.assertIn("GHOSTLOCK_PERMISSION_GRANTS_RESTORE=1", exploit)
            self.assertIn("PERMISSION_GRANTS_RESTORED", output.getvalue())

    def test_a_ghostlock_grant_run_installs_and_verifies_the_framework_boot(
        self,
    ) -> None:
        boot_before = "77777777-7777-7777-7777-777777777777"
        boot_after = "88888888-8888-8888-8888-888888888888"
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
                permission_grants=True,
                skip_build=True,
            )
            target = next(
                target
                for target in TARGETS
                if target.key == "portal-10-omni-3051355900018050"
            )
            boot_ids = [boot_before, boot_after]
            output = io.StringIO()
            exploit_commands: list[list[str]] = []
            states: list[str] = []

            class FakeProcess:
                def __init__(
                    self, arguments, stdout=None, stderr=None, bufsize=0
                ):
                    exploit_commands.append(list(arguments))
                    self.stdout = tempfile.TemporaryFile()
                    for marker in (
                        "wireless ADB persistence install ok=1",
                        "UID1000 ADB framework boot config ok=1",
                        "UID1000 camera LED helper install ok=1",
                        "Battery ART boot hook ok=1",
                        "UID1000 permission grants action ok=1",
                    ):
                        self.stdout.write((marker + "\n").encode())
                    self.stdout.flush()
                    self.stdout.seek(0)

                def poll(self):
                    return 0

                def terminate(self):
                    pass

                def wait(self, timeout=None):
                    return 0

                def kill(self):
                    pass

            def adb_run(arguments, timeout=None, check=False):
                if arguments[:3] == [
                    "shell",
                    "cat",
                    "/proc/sys/kernel/random/boot_id",
                ]:
                    return subprocess.CompletedProcess(
                        arguments, 0, boot_ids.pop(0) + "\n"
                    )
                if arguments[1:2] == ["test"]:
                    return subprocess.CompletedProcess(arguments, 1, "")
                return subprocess.CompletedProcess(arguments, 0, "")

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(provisioner, "connect"))
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "verify_target", return_value=target
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "adb_run", side_effect=adb_run
                    )
                )
                stack.enter_context(mock.patch.object(provisioner, "stage"))
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "kaslr_base", return_value=0x1000
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "memstart", return_value=0x2000
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "validate_uid1000_payload"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "prepare_camera_light_install"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "prepare_exploit_sentinel"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "uninstall_exploit_sentinel"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "disable_adb_authorization_timeout"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner, "verify_requested_state"
                    )
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner,
                        "write_state",
                        side_effect=lambda status, *rest: states.append(status),
                    )
                )
                stack.enter_context(
                    mock.patch.object(provisioner, "reboot_device")
                )
                stack.enter_context(
                    mock.patch.object(
                        provisioner,
                        "connect_after_reboot",
                        return_value=boot_after,
                    )
                )
                push = stack.enter_context(
                    mock.patch.object(provisioner, "push_text_atomic")
                )
                stack.enter_context(
                    mock.patch(
                        "provision_portal.subprocess.Popen", FakeProcess
                    )
                )
                nested = stack.enter_context(
                    mock.patch("provision_portal.PortalProvisioner")
                )
                stack.enter_context(mock.patch.dict(os.environ))
                stack.enter_context(
                    mock.patch("provision_portal.time.sleep")
                )
                stack.enter_context(mock.patch.object(sys, "stdout", output))
                os.environ.pop("PORTAL_SKIP_CLEAN_BOOT", None)
                provisioner.target = target
                provisioner.provision()

            nested.assert_not_called()
            self.assertEqual(len(exploit_commands), 1)
            exploit = exploit_commands[0][-1]
            self.assertIn("GHOSTLOCK_PERMISSION_GRANTS=1", exploit)
            self.assertIn("GHOSTLOCK_ENABLE_WIRELESS_ADB=1", exploit)
            self.assertIn("GHOSTLOCK_UID1000_WIRELESS_ADB=1", exploit)
            self.assertIn("GHOSTLOCK_UID1000_ADB_FRAMEWORK=1", exploit)
            text = output.getvalue()
            self.assertIn(
                "NATIVE_ACTIONS_OK actions=adb_framework_config,"
                "adb_framework_helper,adb_framework_hook,"
                "permission_grants_action,wireless_adb",
                text,
            )
            self.assertIn("PERMISSION_GRANTS_INSTALLED", text)
            self.assertIn("ADB_FRAMEWORK_BOOT_OK", text)
            self.assertEqual(states, ["pending", "complete"])
            remotes = [call.args[1] for call in push.call_args_list]
            self.assertIn(WIRELESS_ADB_INSTALLED_REMOTE, remotes)
            self.assertIn(ADB_FRAMEWORK_BOOT_INSTALLED_REMOTE, remotes)


class SystemThemeControlCliTest(unittest.TestCase):
    def test_flag_accepts_only_light_or_dark_without_default_audio(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--system-theme-control", "dark"],
        ):
            arguments = parse_args()

        self.assertEqual(arguments.system_theme_control, "dark")
        self.assertFalse(arguments.audio)

        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--system-theme-control", "automatic"],
        ):
            with self.assertRaises(SystemExit):
                parse_args()

    def test_android_10_uses_uid1000_but_android_9_uses_shell(self) -> None:
        targets = {target.key: target for target in TARGETS}
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                system_theme_control="light",
            )
            self.assertEqual(
                provisioner.requested_actions(),
                {"system_theme_control": "light"},
            )

            provisioner.target = targets["portal-10-omni-3051355900018050"]
            self.assertTrue(provisioner.needs_uid1000_payload())
            self.assertTrue(provisioner.privileged_requested())

            provisioner.target = targets["portal-plus-aloha-1041515800015050"]
            self.assertFalse(provisioner.needs_uid1000_payload())
            self.assertFalse(provisioner.privileged_requested())

    def test_locked_build_sends_a_strict_property_request(self) -> None:
        target = next(
            target
            for target in TARGETS
            if target.key == "portal-10-omni-3051355900018050"
        )
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                system_theme_control="dark",
            )
            provisioner.target = target
            with (
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ) as adb_run,
                mock.patch("provision_portal.time.sleep"),
            ):
                provisioner.apply_system_theme_request()

        self.assertEqual(
            adb_run.call_args_list,
            [
                mock.call(
                    [
                        "shell",
                        "logcat",
                        "-d",
                        "-s",
                        "PortalSystemTheme:*",
                    ],
                    timeout=10,
                ),
                mock.call(
                    [
                        "shell",
                        "setprop",
                        "debug.portal.system_theme",
                        "none",
                    ],
                    timeout=5,
                    check=True,
                ),
                mock.call(
                    [
                        "shell",
                        "setprop",
                        "debug.portal.system_theme",
                        "dark",
                    ],
                    timeout=5,
                    check=True,
                ),
            ],
        )

    def test_uid1000_payload_rejects_a_hook_for_another_runtime(self) -> None:
        target = next(
            target
            for target in TARGETS
            if target.key == "portal-go-terry-5051355900018050"
        )
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            helper = directory / "helper"
            hook = directory / "hook"
            helper.write_bytes(b"helper")
            hook.write_bytes(
                b"/data/app/dev.portal.uid1000runtime-stale/lib/arm64/"
                b"libportal_uid1000_exec.so\0"
            )
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                directory,
                system_theme_control="dark",
            )
            provisioner.target = target
            with (
                mock.patch.object(
                    provisioner, "uid1000_helper_local", return_value=helper
                ),
                mock.patch.object(
                    provisioner, "uid1000_hook_local", return_value=hook
                ),
            ):
                with self.assertRaisesRegex(
                    ProvisionError, "does not contain the target helper path"
                ):
                    provisioner.validate_uid1000_payload()

                hook.write_bytes(
                    b"prefix/data/portal-uid1000/portal-camera-led-watch\0suffix"
                )
                provisioner.validate_uid1000_payload()

    def test_uid1000_build_does_not_reuse_timestamp_fresh_artifacts(self) -> None:
        target = next(
            target
            for target in TARGETS
            if target.key == "portal-go-terry-5051355900018050"
        )
        with (
            mock.patch(
                "provision_portal.android_build_environment", return_value={}
            ),
            mock.patch(
                "provision_portal.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0),
            ) as run,
        ):
            build(
                target=target,
                build_audio=False,
                build_account=False,
                build_components=False,
                build_shizuku=False,
                build_presence=False,
                build_uid1000=True,
                build_sentinel=False,
            )

        commands = [call.args[0] for call in run.call_args_list]
        self.assertIn(
            ["make", "-B", "-C", str(ROOT / "uid1000-helper"), "all"],
            commands,
        )


def create_ndk_toolchain(ndk: pathlib.Path) -> None:
    toolchain = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    for name in (
        "aarch64-linux-android29-clang",
        "armv7a-linux-androideabi28-clang",
        "armv7a-linux-androideabi29-clang",
    ):
        path = toolchain / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()


def create_sdk_tools(sdk: pathlib.Path) -> pathlib.Path:
    build_tools = sdk / "build-tools" / "37.0.0"
    for path in (
        build_tools / "aapt",
        build_tools / "apksigner",
        build_tools / "zipalign",
        build_tools / "d8",
        sdk / "platforms" / "android-36" / "android.jar",
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    return build_tools


class AndroidBuildEnvironmentTest(unittest.TestCase):
    def test_build_files_do_not_contain_an_author_home_path(self) -> None:
        build_files = [ROOT / "android-env.mk", *ROOT.glob("*/Makefile")]
        for path in build_files:
            self.assertNotIn("/home/jxlarrea", path.read_text(), str(path))

    def test_explicit_sdk_root_is_propagated_to_make(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sdk = pathlib.Path(temporary) / "sdk"
            ndk = sdk / "ndk" / "28.2.13676358"
            create_ndk_toolchain(ndk)
            build_tools = create_sdk_tools(sdk)

            with (
                mock.patch.dict(
                    os.environ,
                    {"ANDROID_SDK_ROOT": str(sdk)},
                    clear=True,
                ),
                mock.patch.object(shutil, "which", return_value="/usr/bin/tool"),
            ):
                environment = android_build_environment()

        self.assertEqual(environment["SDK"], str(sdk))
        self.assertEqual(environment["ANDROID_SDK_ROOT"], str(sdk))
        self.assertEqual(environment["NDK"], str(ndk))
        self.assertEqual(environment["BUILD_TOOLS"], str(build_tools))

    def test_installed_ndk_is_used_instead_of_a_legacy_ndk_variable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            sdk = root / "sdk"
            ndk = root / "ndk"
            create_ndk_toolchain(ndk)
            create_sdk_tools(sdk)

            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "ANDROID_SDK_ROOT": str(sdk),
                        "ANDROID_NDK_HOME": str(ndk),
                        "NDK": str(root / "simpleperf-only"),
                    },
                    clear=True,
                ),
                mock.patch.object(shutil, "which", return_value="/usr/bin/tool"),
            ):
                environment = android_build_environment()

        self.assertEqual(environment["NDK"], str(ndk))
        self.assertEqual(environment["ANDROID_NDK_HOME"], str(ndk))

    def test_missing_sdk_fails_with_configuration_help(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sdk = pathlib.Path(temporary) / "missing-sdk"
            with (
                mock.patch.dict(
                    os.environ,
                    {"ANDROID_SDK_ROOT": str(sdk)},
                    clear=True,
                ),
                mock.patch.object(shutil, "which", return_value="/usr/bin/tool"),
            ):
                with self.assertRaisesRegex(
                    ProvisionError,
                    "no Portal changes were made.*ANDROID_SDK_ROOT",
                ):
                    android_build_environment()


class BundledSimpleperfTest(unittest.TestCase):
    def test_portal_simpleperf_names_the_file_to_push(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            binary = pathlib.Path(temporary) / "simpleperf"
            binary.touch()
            with mock.patch.dict(
                os.environ, {"PORTAL_SIMPLEPERF": str(binary)}, clear=True
            ):
                self.assertEqual(bundled_simpleperf_path(), binary)

    def test_portal_simpleperf_must_point_at_an_existing_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            missing = pathlib.Path(temporary) / "simpleperf"
            with (
                mock.patch.dict(
                    os.environ, {"PORTAL_SIMPLEPERF": str(missing)}, clear=True
                ),
                mock.patch.object(
                    pathlib.Path, "home", return_value=pathlib.Path(temporary)
                ),
                mock.patch("sys.stdout", new_callable=io.StringIO) as stdout,
            ):
                self.assertIsNone(bundled_simpleperf_path())
            self.assertIn(str(missing), stdout.getvalue())

    def test_broken_override_falls_back_to_an_installed_ndk(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            ndk = root / "ndk"
            binary = ndk / "simpleperf/bin/android/arm64/simpleperf"
            binary.parent.mkdir(parents=True)
            binary.touch()
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        "PORTAL_SIMPLEPERF": str(root / "gone"),
                        "ANDROID_NDK_HOME": str(ndk),
                    },
                    clear=True,
                ),
                mock.patch("sys.stdout", new_callable=io.StringIO) as stdout,
            ):
                self.assertEqual(bundled_simpleperf_path(), binary)
            self.assertIn("PORTAL_SIMPLEPERF", stdout.getvalue())


class AdbAuthorizationTimeoutCliTest(unittest.TestCase):
    def test_standalone_flag_needs_no_root_action(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--disable-adb-auth-timeout"],
        ):
            arguments = parse_args()

        self.assertTrue(arguments.disable_adb_auth_timeout)
        self.assertFalse(arguments.audio)
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                disable_adb_auth_timeout=True,
            )
            self.assertEqual(
                provisioner.requested_actions(),
                {"disable_adb_auth_timeout": True},
            )
            self.assertFalse(provisioner.privileged_requested())
            provisioner.target = TARGETS[0]
            self.assertFalse(
                provisioner.adb_framework_boot_persistence_requested()
            )
            self.assertFalse(provisioner.needs_uid1000_payload())

    def test_disable_and_restore_preserve_an_absent_original_setting(self) -> None:
        current = {
            ADB_ENABLED_SETTING: "0",
            "adb_allowed_connection_time": "null",
        }
        saved: list[str] = []

        def adb_run(
            arguments: list[str],
            timeout: float | None = None,
            check: bool = False,
        ) -> subprocess.CompletedProcess[str]:
            del timeout, check
            if arguments[:2] == ["shell", "cat"]:
                if not saved:
                    return subprocess.CompletedProcess(arguments, 1, "")
                return subprocess.CompletedProcess(arguments, 0, saved[0])
            if arguments[1:4] == ["settings", "get", "global"]:
                return subprocess.CompletedProcess(
                    arguments, 0, current[arguments[4]] + "\n"
                )
            if arguments[1:4] == ["settings", "put", "global"]:
                current[arguments[4]] = arguments[-1]
            elif arguments[1:4] == ["settings", "delete", "global"]:
                current[arguments[4]] = "null"
            return subprocess.CompletedProcess(arguments, 0, "")

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                disable_adb_auth_timeout=True,
            )
            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(
                    provisioner,
                    "push_text_atomic",
                    side_effect=lambda contents, remote: (
                        self.assertEqual(remote, ADB_AUTH_TIMEOUT_BACKUP_REMOTE),
                        saved.append(contents),
                    ),
                ),
            ):
                provisioner.disable_adb_authorization_timeout()
                self.assertEqual(current[ADB_ENABLED_SETTING], "1")
                self.assertEqual(current["adb_allowed_connection_time"], "0")
                provisioner.disable_adb_auth_timeout = False
                provisioner.restore_adb_auth_timeout = True
                provisioner.restore_adb_authorization_timeout()

        self.assertEqual(current[ADB_ENABLED_SETTING], "1")
        self.assertEqual(current["adb_allowed_connection_time"], "null")

    def test_kiosk_profile_includes_non_expiring_adb_authorization(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--profile", "kiosk"],
        ):
            arguments = parse_args()

        self.assertTrue(arguments.disable_adb_auth_timeout)

    def test_privileged_timeout_action_installs_boot_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            for target in TARGETS:
                with self.subTest(target=target.key):
                    provisioner = PortalProvisioner(
                        "192.0.2.1:5555",
                        1,
                        pathlib.Path(temporary),
                        audio=True,
                        disable_adb_auth_timeout=True,
                    )
                    provisioner.target = target
                    self.assertTrue(
                        provisioner.adb_framework_boot_persistence_requested()
                    )
                    self.assertTrue(provisioner.needs_uid1000_payload())

    def test_wireless_adb_waits_for_framework_boot_recovery_on_all_targets(
        self,
    ) -> None:
        target = next(
            target
            for target in TARGETS
            if target.key == "portal-go-terry-5051355900018050"
        )
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
            )
            provisioner.target = target
            provisioner.persist_wireless_adb = True
            with (
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, "5555\n"),
                ),
                mock.patch.object(provisioner, "verify_adb_auth_timeout"),
                mock.patch.object(
                    provisioner, "verify_adb_framework_enabled"
                ) as verify_framework,
            ):
                provisioner.verify_requested_state()

        verify_framework.assert_called_once_with(wait_seconds=45)

    def test_meta_account_preflight_enables_new_host_prompts_first(self) -> None:
        order: list[str] = []
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                remove_meta_accounts=True,
            )
            with (
                mock.patch.object(
                    provisioner,
                    "ensure_adb_framework_enabled",
                    side_effect=lambda: order.append("adb-framework"),
                ) as ensure,
                mock.patch.object(
                    provisioner,
                    "meta_accounts",
                    side_effect=lambda: order.append("accounts") or [],
                ),
                mock.patch.object(
                    provisioner,
                    "disabled_meta_authenticators",
                    return_value=set(),
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess(
                        [], 0, "# portal-meta-accounts-before-v1\n"
                    ),
                ),
            ):
                provisioner.meta_accounts_preflight()

        ensure.assert_called_once_with()
        self.assertEqual(order[:2], ["adb-framework", "accounts"])

    def test_framework_enable_must_persist(self) -> None:
        def adb_run(
            arguments: list[str],
            timeout: float | None = None,
            check: bool = False,
        ) -> subprocess.CompletedProcess[str]:
            del timeout, check
            output = "0\n" if arguments[1:4] == ["settings", "get", "global"] else ""
            return subprocess.CompletedProcess(arguments, 0, output)

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            with mock.patch.object(provisioner, "adb_run", side_effect=adb_run):
                with self.assertRaisesRegex(
                    ProvisionError, "authorization prompts cannot appear"
                ):
                    provisioner.ensure_adb_framework_enabled()


class KioskHomeResumeTest(unittest.TestCase):
    def test_existing_device_owner_is_restored_as_home_before_bootstraps(
        self,
    ) -> None:
        def adb_run(
            arguments: list[str],
            timeout: float | None = None,
            check: bool = False,
        ) -> subprocess.CompletedProcess[str]:
            del timeout, check
            if arguments[1:4] == ["pm", "path", "me.jxl.kiosk_satellite"]:
                return subprocess.CompletedProcess(
                    arguments,
                    0,
                    "package:/data/app/me.jxl.kiosk_satellite/base.apk\n",
                )
            if arguments[1:3] == ["dumpsys", "device_policy"]:
                return subprocess.CompletedProcess(
                    arguments,
                    0,
                    "Device Owner:\n"
                    "  admin=ComponentInfo{"
                    "me.jxl.kiosk_satellite/"
                    "me.jxl.kiosk_satellite.KioskAdminReceiver}\n",
                )
            raise AssertionError(arguments)

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                device_owner=True,
                kiosk_home=True,
            )
            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(provisioner, "ensure_kiosk_home") as ensure,
            ):
                restored = (
                    provisioner.restore_existing_kiosk_home_before_bootstraps()
                )

        self.assertTrue(restored)
        ensure.assert_called_once_with()

    def test_unowned_install_is_not_changed_before_bootstraps(self) -> None:
        def adb_run(
            arguments: list[str],
            timeout: float | None = None,
            check: bool = False,
        ) -> subprocess.CompletedProcess[str]:
            del timeout, check
            output = (
                "package:/data/app/me.jxl.kiosk_satellite/base.apk\n"
                if arguments[1:3] == ["pm", "path"]
                else "Device Owner: none\n"
            )
            return subprocess.CompletedProcess(arguments, 0, output)

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                device_owner=True,
                kiosk_home=True,
            )
            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(provisioner, "ensure_kiosk_home") as ensure,
            ):
                restored = (
                    provisioner.restore_existing_kiosk_home_before_bootstraps()
                )

        self.assertFalse(restored)
        ensure.assert_not_called()


class ShizukuCliTest(unittest.TestCase):
    def test_download_failure_is_reported_before_any_reboot(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                shizuku=True,
                skip_build=True,
            )
            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(provisioner, "verify_target"),
                mock.patch.object(provisioner, "adb_framework_boot_preflight"),
                mock.patch.object(
                    provisioner,
                    "resolve_shizuku_apk",
                    side_effect=ProvisionError(
                        "Shizuku APK download failed on the host computer"
                    ),
                ),
                mock.patch.object(provisioner, "reboot") as reboot,
            ):
                with self.assertRaisesRegex(ProvisionError, "host computer"):
                    provisioner.provision()

            reboot.assert_not_called()


class RemoteWipeCliTest(unittest.TestCase):
    def test_portal_plus_aloha_debloat_uses_only_validated_components(self) -> None:
        target = next(
            target
            for target in TARGETS
            if target.key == "portal-plus-aloha-1041515800015050"
        )
        states = {
            component: ("test", "default")
            for component in DEBLOAT_COMPONENT_NAMES
        }
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                debloat=True,
            )
            provisioner.target = target
            captured: list[str] = []
            with (
                mock.patch.object(
                    provisioner, "read_component_backup", return_value=states
                ),
                mock.patch.object(
                    provisioner,
                    "push_text_atomic",
                    side_effect=lambda contents, remote: captured.append(contents),
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 1, ""),
                ),
            ):
                provisioner.prepare_component_actions()

        action_lines = captured[0].splitlines()[1:]
        self.assertEqual(len(action_lines), 39)
        self.assertEqual(
            action_lines,
            [
                f"disable\t{component}"
                for component in PORTAL_PLUS_ALOHA_SAFE_COMPONENT_NAMES
            ],
        )

    def test_portal_plus_restore_still_undoes_every_saved_component(self) -> None:
        target = next(
            target
            for target in TARGETS
            if target.key == "portal-plus-aloha-1041515800015050"
        )
        states = {
            component: ("test", "default")
            for component in DEBLOAT_COMPONENT_NAMES
        }
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                restore_bloat=True,
            )
            provisioner.target = target
            captured: list[str] = []
            with (
                mock.patch.object(
                    provisioner, "read_component_backup", return_value=states
                ),
                mock.patch.object(
                    provisioner,
                    "push_text_atomic",
                    side_effect=lambda contents, remote: captured.append(contents),
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ),
            ):
                provisioner.prepare_component_actions()

        self.assertEqual(len(captured[0].splitlines()[1:]), len(DEBLOAT_COMPONENT_NAMES))

    def test_portal_plus_detects_cross_model_component_overrides(self) -> None:
        target = next(
            target
            for target in TARGETS
            if target.key == "portal-plus-aloha-1041515800015050"
        )
        outside_profile = next(
            component
            for component in DEBLOAT_COMPONENT_NAMES
            if component not in PORTAL_PLUS_ALOHA_SAFE_COMPONENT_NAMES
        )
        saved = {
            component: ("test", "default")
            for component in DEBLOAT_COMPONENT_NAMES
        }
        current = dict(saved)
        current[outside_profile] = ("test", "disabled")
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            provisioner.target = target

            self.assertEqual(
                provisioner.unexpected_disabled_debloat_components(saved, current),
                [outside_profile],
            )

    def test_combined_ota_waits_for_remote_wipe_component_actions(self) -> None:
        target = next(
            target
            for target in TARGETS
            if target.key == "portal-go-terry-5051355900018050"
        )
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                disable_updates=True,
                debloat=True,
                block_remote_wipe=True,
            )
            provisioner.target = target
            provisioner.ota_already_configured = False
            provisioner.debloat_already_configured = True
            provisioner.remote_wipe_already_configured = False
            real_popen = subprocess.Popen
            action_processes: list[subprocess.Popen[bytes]] = []

            def action_process(
                *args: object, **kwargs: object
            ) -> subprocess.Popen[bytes]:
                script = (
                    "import sys, time\n"
                    "sys.stdout.write('OTA block file install ok=1\\n')\n"
                    "sys.stdout.write('component ctl child=123 status=00000000 "
                    "ok=1 uid=0 euid=0\\n')\n"
                    "sys.stdout.flush()\n"
                    "time.sleep(30)\n"
                )
                process = real_popen(
                    [sys.executable, "-c", script],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    bufsize=0,
                )
                action_processes.append(process)
                return process

            output = io.StringIO()
            with (
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ),
                mock.patch(
                    "provision_portal.subprocess.Popen",
                    side_effect=action_process,
                ),
                mock.patch.object(sys, "stdout", output),
            ):
                self.assertTrue(provisioner.exploit(0x1000, 0x2000, 1))
            for process in action_processes:
                assert process.stdout is not None
                process.stdout.close()

        self.assertIn(
            "NATIVE_ACTIONS_OK actions=component_profile,ota_block",
            output.getvalue(),
        )

    def test_combined_component_actions_are_a_single_bootstrap_phase(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                debloat=True,
                block_remote_wipe=True,
            )

            self.assertTrue(provisioner.only_component_actions_requested())

            provisioner.audio = True
            self.assertFalse(provisioner.only_component_actions_requested())

    def test_completed_component_profiles_are_not_reapplied(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                debloat=True,
                block_remote_wipe=True,
            )
            provisioner.debloat_already_configured = True
            provisioner.remote_wipe_already_configured = True

            self.assertFalse(provisioner.needs_component_ctl())

            provisioner.remote_wipe_already_configured = False
            self.assertTrue(provisioner.needs_component_ctl())

            provisioner.remote_wipe_already_configured = True
            provisioner.debloat_already_configured = False
            self.assertTrue(provisioner.needs_component_ctl())

    def test_standalone_block_targets_only_the_two_receivers(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--block-remote-wipe"],
        ):
            arguments = parse_args()

        self.assertTrue(arguments.block_remote_wipe)
        self.assertFalse(arguments.audio)

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                block_remote_wipe=True,
            )
            captured: list[str] = []
            states = {component: "default" for component in REMOTE_WIPE_COMPONENTS}
            with (
                mock.patch.object(
                    provisioner,
                    "ensure_remote_wipe_backup",
                    return_value=states,
                ),
                mock.patch.object(
                    provisioner,
                    "push_text_atomic",
                    side_effect=lambda contents, remote: captured.append(contents),
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ),
            ):
                provisioner.prepare_component_actions()

        self.assertEqual(
            provisioner.requested_actions(), {"block_remote_wipe": True}
        )
        self.assertTrue(provisioner.privileged_requested())
        self.assertEqual(len(captured), 1)
        action_lines = captured[0].splitlines()[1:]
        self.assertEqual(
            action_lines,
            [f"disable\t{component}" for component in REMOTE_WIPE_COMPONENTS],
        )

    def test_kiosk_profile_includes_remote_wipe_block(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--profile", "kiosk"],
        ):
            arguments = parse_args()

        self.assertTrue(arguments.block_remote_wipe)

    def test_restore_preserves_each_saved_component_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                restore_remote_wipe=True,
            )
            states = {
                REMOTE_WIPE_COMPONENTS[0]: "default",
                REMOTE_WIPE_COMPONENTS[1]: "enabled",
            }
            captured: list[str] = []
            with (
                mock.patch.object(
                    provisioner,
                    "read_remote_wipe_backup",
                    return_value=states,
                ),
                mock.patch.object(
                    provisioner,
                    "push_text_atomic",
                    side_effect=lambda contents, remote: captured.append(contents),
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ),
            ):
                provisioner.prepare_component_actions()

        self.assertEqual(
            captured[0].splitlines()[1:],
            [
                f"default\t{REMOTE_WIPE_COMPONENTS[0]}",
                f"enable\t{REMOTE_WIPE_COMPONENTS[1]}",
            ],
        )


class KioskPermissionsCliTest(unittest.TestCase):
    def test_standalone_permission_action_does_not_select_root_or_audio(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--kiosk-permissions"],
        ):
            arguments = parse_args()

        self.assertTrue(arguments.kiosk_permissions)
        self.assertFalse(arguments.audio)

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                kiosk_permissions=True,
            )
            self.assertEqual(
                provisioner.requested_actions(),
                {"kiosk_permissions": True},
            )
            self.assertFalse(provisioner.privileged_requested())

    def test_kiosk_profile_includes_permissions(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--profile", "kiosk"],
        ):
            arguments = parse_args()

        self.assertTrue(arguments.kiosk_permissions)
        self.assertTrue(arguments.install_kiosk_satellite)

    def test_permission_action_never_changes_accessibility_services(self) -> None:
        calls: list[list[str]] = []

        def adb_run(
            arguments: list[str],
            timeout: float | None = None,
            check: bool = False,
        ) -> subprocess.CompletedProcess[str]:
            del timeout, check
            calls.append(arguments)
            output = "Events injected: 1\n" if "monkey" in arguments else ""
            return subprocess.CompletedProcess(arguments, 0, output)

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                kiosk_permissions=True,
            )
            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(provisioner, "verify_kiosk_permissions"),
            ):
                provisioner.apply_kiosk_permissions()

        rendered = [" ".join(command) for command in calls]
        self.assertEqual(
            sum(command.startswith("shell pm grant ") for command in rendered),
            7,
        )
        self.assertEqual(
            sum(command.startswith("shell appops set ") for command in rendered),
            3,
        )
        self.assertTrue(
            any("dumpsys deviceidle whitelist +me.jxl.kiosk_satellite" in command
                for command in rendered)
        )
        self.assertFalse(
            any("enabled_accessibility_services" in command for command in rendered)
        )


class KioskSatelliteInstallCliTest(unittest.TestCase):
    def test_standalone_install_does_not_select_root_or_audio(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--install-kiosk-satellite"],
        ):
            arguments = parse_args()

        self.assertTrue(arguments.install_kiosk_satellite)
        self.assertFalse(arguments.audio)

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                install_kiosk_satellite=True,
            )
            self.assertEqual(
                provisioner.requested_actions(),
                {"install_kiosk_satellite": True},
            )
            self.assertFalse(provisioner.privileged_requested())

    def test_release_selection_prefers_first_supported_device_abi(self) -> None:
        tag = "2026.10.23"
        arm64_name = f"kiosk-satellite-{tag}.arm64-v8a.apk"
        universal_name = f"kiosk-satellite-{tag}.apk"
        release = {
            "tag_name": tag,
            "assets": [
                {
                    "name": universal_name,
                    "browser_download_url": (
                        f"{KIOSK_RELEASE_DOWNLOAD_PREFIX}{tag}/{universal_name}"
                    ),
                    "digest": "sha256:" + "a" * 64,
                    "size": 200,
                },
                {
                    "name": arm64_name,
                    "browser_download_url": (
                        f"{KIOSK_RELEASE_DOWNLOAD_PREFIX}{tag}/{arm64_name}"
                    ),
                    "digest": "sha256:" + "b" * 64,
                    "size": 100,
                },
            ],
        }

        selected = PortalProvisioner.select_kiosk_release_asset(
            release, ("arm64-v8a", "armeabi-v7a")
        )

        self.assertEqual(
            selected,
            (tag, arm64_name, 100, "b" * 64, "arm64-v8a"),
        )

    def test_release_selection_rejects_asset_without_github_digest(self) -> None:
        tag = "2026.10.23"
        name = f"kiosk-satellite-{tag}.arm64-v8a.apk"
        release = {
            "tag_name": tag,
            "assets": [
                {
                    "name": name,
                    "browser_download_url": (
                        f"{KIOSK_RELEASE_DOWNLOAD_PREFIX}{tag}/{name}"
                    ),
                    "digest": None,
                    "size": 100,
                }
            ],
        }

        with self.assertRaisesRegex(ProvisionError, "SHA-256"):
            PortalProvisioner.select_kiosk_release_asset(
                release, ("arm64-v8a",)
            )

    def test_existing_install_is_preserved_without_release_lookup(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                install_kiosk_satellite=True,
            )
            with (
                mock.patch.object(
                    provisioner,
                    "kiosk_satellite_version",
                    return_value="2026.10.22",
                ),
                mock.patch.object(
                    provisioner, "resolve_kiosk_satellite_apk"
                ) as resolve,
            ):
                provisioner.ensure_kiosk_satellite()

        resolve.assert_not_called()

    def test_missing_install_is_installed_and_launched(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            apk = pathlib.Path(temporary) / "kiosk-satellite.apk"
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                install_kiosk_satellite=True,
            )
            with (
                mock.patch.object(
                    provisioner,
                    "kiosk_satellite_version",
                    side_effect=(None, "2026.10.23"),
                ),
                mock.patch.object(
                    provisioner,
                    "resolve_kiosk_satellite_apk",
                    return_value=(apk, "2026.10.23", "arm64-v8a"),
                ),
                mock.patch.object(
                    provisioner, "install_apk_preserving_verifier"
                ) as install,
                mock.patch.object(provisioner, "settle_package_state"),
                mock.patch.object(provisioner, "verify_package_verifier_state"),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess(
                        [], 0, "Events injected: 1\n"
                    ),
                ) as adb_run,
            ):
                provisioner.ensure_kiosk_satellite()

        install.assert_called_once_with(apk, "kiosk-satellite")
        self.assertIn("monkey", adb_run.call_args.args[0])

    def test_each_apk_install_records_its_own_verifier_baseline(self) -> None:
        verifier_states = iter(
            ("", "package:com.facebook.appverifier\n")
        )

        def adb_run(
            arguments: list[str],
            timeout: float | None = None,
            check: bool = False,
        ) -> subprocess.CompletedProcess[str]:
            del timeout, check
            if arguments[:5] == ["shell", "pm", "list", "packages", "-d"]:
                return subprocess.CompletedProcess(
                    arguments, 0, next(verifier_states)
                )
            if arguments[0] == "push":
                return subprocess.CompletedProcess(arguments, 0, "1 file pushed\n")
            return subprocess.CompletedProcess(arguments, 0, "Success\n")

        with tempfile.TemporaryDirectory() as temporary:
            apk = pathlib.Path(temporary) / "payload.apk"
            apk.touch()
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            with mock.patch.object(provisioner, "adb_run", side_effect=adb_run):
                provisioner.install_apk_preserving_verifier(apk, "first")
                self.assertFalse(
                    provisioner.package_verifier_before_install_disabled
                )
                provisioner.install_apk_preserving_verifier(apk, "second")
                self.assertTrue(
                    provisioner.package_verifier_before_install_disabled
                )


class CorepatternRouteCliTest(unittest.TestCase):
    @staticmethod
    def aloha_target():
        return next(
            target
            for target in TARGETS
            if target.key == "portal-plus-aloha-1041552900018050"
        )

    def test_unported_actions_are_refused_for_corepattern_targets(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary), audio=True
            )
            provisioner.target = self.aloha_target()
            self.assertEqual(
                provisioner.corepattern_unsupported_actions(), ["audio"]
            )
            with self.assertRaisesRegex(
                ProvisionError,
                "not supported on the corepattern root route yet: audio",
            ):
                provisioner.ensure_route_actions_supported()

    def test_permission_grants_is_allowed_and_ghostlock_is_unaffected(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            grants = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
            )
            grants.target = self.aloha_target()
            self.assertTrue(grants.privileged_requested())
            self.assertEqual(grants.corepattern_unsupported_actions(), [])
            grants.ensure_route_actions_supported()

            ghostlock = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary), audio=True
            )
            ghostlock.target = next(
                target
                for target in TARGETS
                if target.key == "portal-go-terry-5051355900018050"
            )
            self.assertEqual(ghostlock.corepattern_unsupported_actions(), [])
            ghostlock.ensure_route_actions_supported()

    def test_the_grant_packages_help_names_both_route_defaults(self) -> None:
        output = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["provision_portal.py", "--help"]),
            mock.patch.dict(os.environ, {"COLUMNS": "400"}),
            contextlib.redirect_stdout(output),
            self.assertRaises(SystemExit),
        ):
            parse_args()
        help_text = output.getvalue()
        self.assertIn(
            "default: com.portal.permtester on the GhostLock route; "
            "com.google.android.gms,com.google.android.gsf,com.android.vending "
            "on the corepattern route",
            help_text,
        )
        self.assertNotIn("package (default: com.portal.permtester)", help_text)

    def test_the_grants_help_names_the_direct_edit_and_the_helper(self) -> None:
        output = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["provision_portal.py", "--help"]),
            mock.patch.dict(os.environ, {"COLUMNS": "400"}),
            contextlib.redirect_stdout(output),
            self.assertRaises(SystemExit),
        ):
            parse_args()
        help_text = output.getvalue()
        self.assertIn(
            "the GhostLock route edits the file directly, and the corepattern "
            "route runs the portal-packages helper",
            help_text,
        )
        self.assertNotIn("installs the UID-1000 helper and boot hook", help_text)
        self.assertNotIn("permission-grant-rules", help_text)

    def test_the_removed_grant_rules_option_is_refused(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            [
                "provision_portal.py",
                "--permission-grants",
                "--permission-grant-rules",
                "com.portal.permtester android.permission.MANAGE_USERS",
            ],
        ):
            with self.assertRaises(SystemExit):
                parse_args()

    def test_persistent_wireless_adb_is_supported_on_the_corepattern_route(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            wireless = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                directory,
                persistent_wireless_adb=True,
            )
            wireless.target = self.aloha_target()
            self.assertTrue(wireless.privileged_requested())
            self.assertEqual(wireless.corepattern_unsupported_actions(), [])
            wireless.ensure_route_actions_supported()
            for options in (
                {"wireless_adb_only": True},
                {"adb_framework_only": True},
            ):
                with self.subTest(options=options):
                    phase = PortalProvisioner(
                        "192.0.2.1:5555", 1, directory, **options
                    )
                    phase.target = self.aloha_target()
                    self.assertEqual(phase.corepattern_unsupported_actions(), [])

    def test_recover_refuses_unported_state_actions_before_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary), recover=True
            )
            provisioner.target = self.aloha_target()
            with (
                mock.patch.object(
                    provisioner,
                    "read_state",
                    return_value={
                        "schema": 1,
                        "status": "pending",
                        "actions": {"audio": True},
                    },
                ),
                mock.patch.object(provisioner, "adb_run") as adb_run,
            ):
                with self.assertRaisesRegex(
                    ProvisionError,
                    "not supported on the corepattern root route yet: audio",
                ):
                    provisioner.recover_actions()
            adb_run.assert_not_called()

    def test_recover_resumes_a_pending_permission_grants_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary), recover=True
            )
            provisioner.target = self.aloha_target()
            with (
                mock.patch.object(
                    provisioner,
                    "read_state",
                    return_value={
                        "schema": 1,
                        "status": "pending",
                        "actions": {"permission_grants": True},
                    },
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ) as adb_run,
            ):
                self.assertTrue(provisioner.recover_actions())
            self.assertTrue(provisioner.permission_grants)
            self.assertEqual(adb_run.call_count, 1)

    def test_the_state_manifest_records_the_grant_mode(self) -> None:
        for name in ("permission_grants_dump", "permission_grants_restore"):
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as temporary:
                    directory = pathlib.Path(temporary)
                    provisioner = PortalProvisioner(
                        "192.0.2.1:5555",
                        1,
                        directory,
                        permission_grants=True,
                        **{name: True},
                    )
                    with mock.patch.object(
                        provisioner,
                        "adb_run",
                        return_value=subprocess.CompletedProcess([], 0, ""),
                    ):
                        provisioner.write_state("pending")
                    state = json.loads(
                        (
                            directory / "portal-provision-state-v1.json"
                        ).read_text(encoding="utf-8")
                    )
                    self.assertEqual(
                        state["actions"],
                        {"permission_grants": True, name: True},
                    )

    def test_recover_restores_the_grant_mode_from_the_manifest(self) -> None:
        for name in ("permission_grants_dump", "permission_grants_restore"):
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = PortalProvisioner(
                        "192.0.2.1:5555",
                        1,
                        pathlib.Path(temporary),
                        recover=True,
                    )
                    provisioner.target = self.aloha_target()
                    with (
                        mock.patch.object(
                            provisioner,
                            "read_state",
                            return_value={
                                "schema": 1,
                                "status": "pending",
                                "actions": {
                                    "permission_grants": True,
                                    name: True,
                                },
                            },
                        ),
                        mock.patch.object(
                            provisioner,
                            "adb_run",
                            return_value=subprocess.CompletedProcess([], 0, ""),
                        ),
                    ):
                        self.assertTrue(provisioner.recover_actions())
                    self.assertTrue(provisioner.permission_grants)
                    self.assertEqual(
                        provisioner.permission_grants_dump,
                        name == "permission_grants_dump",
                    )
                    self.assertEqual(
                        provisioner.permission_grants_restore,
                        name == "permission_grants_restore",
                    )

    def test_ota_prep_flag_parses_and_requests_the_action(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--ota-prep"],
        ):
            arguments = parse_args()

        self.assertTrue(arguments.ota_prep)
        self.assertFalse(arguments.audio)

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                ota_prep=True,
            )
            self.assertEqual(
                provisioner.requested_actions(), {"ota_prep": True}
            )
            self.assertTrue(provisioner.privileged_requested())

    def test_ota_prep_is_refused_on_the_ghostlock_route(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            corepattern = PortalProvisioner(
                "192.0.2.1:5555", 1, directory, ota_prep=True
            )
            corepattern.target = self.aloha_target()
            self.assertEqual(corepattern.ghostlock_unsupported_actions(), [])
            corepattern.ensure_route_actions_supported()

            ghostlock = PortalProvisioner(
                "192.0.2.1:5555", 1, directory, ota_prep=True
            )
            ghostlock.target = next(
                target
                for target in TARGETS
                if target.key == "portal-go-terry-5051355900018050"
            )
            self.assertEqual(
                ghostlock.ghostlock_unsupported_actions(), ["ota_prep"]
            )
            with self.assertRaisesRegex(
                ProvisionError,
                "not supported on the GhostLock root route: ota_prep",
            ):
                ghostlock.ensure_route_actions_supported()

    def test_gsf_id_dump_flag_parses_and_requests_the_action(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--gsf-id-dump"],
        ):
            arguments = parse_args()

        self.assertTrue(arguments.gsf_id_dump)
        self.assertFalse(arguments.permission_grants)
        self.assertFalse(arguments.audio)

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                gsf_id_dump=True,
            )
            self.assertEqual(
                provisioner.requested_actions(), {"gsf_id_dump": True}
            )
            self.assertTrue(provisioner.privileged_requested())
            self.assertTrue(provisioner.later_bootstrap_action_requested())

    def test_gsf_id_dump_is_rejected_alongside_a_read_only_or_recover_mode(
        self,
    ) -> None:
        for mode in ("--recover", "--status"):
            with self.subTest(mode=mode):
                with mock.patch.object(
                    sys,
                    "argv",
                    ["provision_portal.py", mode, "--gsf-id-dump"],
                ):
                    with self.assertRaises(SystemExit):
                        parse_args()

    def test_gsf_id_dump_is_refused_on_the_ghostlock_route(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            corepattern = PortalProvisioner(
                "192.0.2.1:5555", 1, directory, gsf_id_dump=True
            )
            corepattern.target = self.aloha_target()
            self.assertEqual(corepattern.ghostlock_unsupported_actions(), [])
            corepattern.ensure_route_actions_supported()

            ghostlock = PortalProvisioner(
                "192.0.2.1:5555", 1, directory, gsf_id_dump=True
            )
            ghostlock.target = next(
                target
                for target in TARGETS
                if target.key == "portal-go-terry-5051355900018050"
            )
            self.assertEqual(
                ghostlock.ghostlock_unsupported_actions(), ["gsf_id_dump"]
            )
            with self.assertRaisesRegex(
                ProvisionError,
                "not supported on the GhostLock root route: gsf_id_dump",
            ):
                ghostlock.ensure_route_actions_supported()

    def test_recover_resumes_a_pending_ota_prep_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary), recover=True
            )
            provisioner.target = self.aloha_target()
            with (
                mock.patch.object(
                    provisioner,
                    "read_state",
                    return_value={
                        "schema": 1,
                        "status": "pending",
                        "actions": {"ota_prep": True},
                    },
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ) as adb_run,
            ):
                self.assertTrue(provisioner.recover_actions())
            self.assertTrue(provisioner.ota_prep)
            self.assertEqual(adb_run.call_count, 1)

    def test_recover_resumes_a_pending_gsf_id_dump_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary), recover=True
            )
            provisioner.target = self.aloha_target()
            with (
                mock.patch.object(
                    provisioner,
                    "read_state",
                    return_value={
                        "schema": 1,
                        "status": "pending",
                        "actions": {"gsf_id_dump": True},
                    },
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ) as adb_run,
            ):
                self.assertTrue(provisioner.recover_actions())
            self.assertTrue(provisioner.gsf_id_dump)
            self.assertEqual(adb_run.call_count, 1)

    def test_corepattern_artifacts_are_hashed_for_the_state_manifest(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            build_dir = directory / "build"
            build_dir.mkdir()
            names = (
                "portal-exploit",
                "portal-packages",
                "portal-adb-boot",
                "ota-flip",
                "ue-flip",
            )
            files = {}
            for name in names:
                path = build_dir / name
                path.write_bytes(("content-" + name).encode())
                files[name] = path
            provisioner = PortalProvisioner("192.0.2.1:5555", 1, directory)
            provisioner.target = self.aloha_target()
            with (
                mock.patch(
                    "provision_portal.COREPATTERN_EXPLOIT_LOCAL",
                    files["portal-exploit"],
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_PACKAGES_LOCAL",
                    files["portal-packages"],
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_ADB_BOOT_LOCAL",
                    files["portal-adb-boot"],
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_OTA_FLIP_LOCAL",
                    files["ota-flip"],
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_UE_FLIP_LOCAL",
                    files["ue-flip"],
                ),
            ):
                hashes = provisioner.selected_artifact_hashes()

        for name in names:
            self.assertEqual(
                hashes[str(files[name])],
                hashlib.sha256(("content-" + name).encode()).hexdigest(),
            )

    def test_provision_refuses_before_building_or_touching_the_device(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary), audio=True
            )
            target = self.aloha_target()
            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(provisioner, "adb_run") as adb_run,
                mock.patch(
                    "provision_portal.android_build_environment"
                ) as build_environment,
                mock.patch.object(provisioner, "reboot") as reboot,
            ):
                provisioner.target = target
                with self.assertRaisesRegex(ProvisionError, "audio"):
                    provisioner.provision()
            build_environment.assert_not_called()
            adb_run.assert_not_called()
            reboot.assert_not_called()

    def test_dry_run_reports_the_corepattern_route_and_missing_artifacts(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            exploit = directory / "missing-portal-exploit"
            packages = directory / "missing-portal-packages"
            adb_boot = directory / "missing-portal-adb-boot"
            ota_flip = directory / "missing-ota-flip"
            ue_flip = directory / "missing-ue-flip"
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                directory,
                permission_grants=True,
            )
            provisioner.target = self.aloha_target()
            output = io.StringIO()
            with (
                mock.patch(
                    "provision_portal.COREPATTERN_EXPLOIT_LOCAL", exploit
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_PACKAGES_LOCAL", packages
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_ADB_BOOT_LOCAL", adb_boot
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_OTA_FLIP_LOCAL", ota_flip
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_UE_FLIP_LOCAL", ue_flip
                ),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.dry_run_report({})

        report = json.loads(output.getvalue().strip().removeprefix("DRY_RUN "))
        self.assertEqual(report["root_route"], "corepattern")
        self.assertEqual(report["unsupported_route_actions"], [])
        self.assertTrue(report["requires_exploit"])
        self.assertEqual(
            report["build_outputs"],
            {
                str(exploit): False,
                str(packages): False,
                str(adb_boot): False,
                str(ota_flip): False,
                str(ue_flip): False,
            },
        )

    def test_print_root_route_reports_the_route_without_changing_the_device(
        self,
    ) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--print-root-route"],
        ):
            arguments = parse_args()
        self.assertTrue(arguments.print_root_route)
        self.assertFalse(arguments.audio)

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                print_root_route=True,
            )
            provisioner.target = self.aloha_target()
            output = io.StringIO()
            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=provisioner.target
                ),
                mock.patch.object(provisioner, "adb_run") as adb_run,
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.provision()
            adb_run.assert_not_called()
        self.assertIn("ROOT_ROUTE=corepattern", output.getvalue())

    def test_print_root_route_is_rejected_with_provisioning_actions(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--print-root-route", "--audio"],
        ):
            with self.assertRaises(SystemExit):
                parse_args()

    def test_print_root_route_still_makes_the_requested_backup(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            backup = directory / "portal-backup.tar.gz"
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                directory,
                print_root_route=True,
                backup_path=backup,
            )
            provisioner.target = self.aloha_target()
            output = io.StringIO()
            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=provisioner.target
                ),
                mock.patch.object(provisioner, "create_backup_bundle") as create,
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.provision()
            create.assert_called_once_with(backup)
        self.assertIn("ROOT_ROUTE=corepattern", output.getvalue())

    def test_dry_run_reports_the_restarts_each_run_makes(self) -> None:
        cases = (
            ({"permission_grants": True}, 2),
            ({"permission_grants": True, "gsf_id_dump": True}, 2),
            ({"gsf_id_dump": True}, 2),
            ({"permission_grants": True, "ota_prep": True}, 1),
            ({"permission_grants": True, "kiosk_permissions": True}, 3),
            ({"persistent_wireless_adb": True}, 3),
            ({"install_kiosk_satellite": True}, 0),
            ({"kiosk_home": True}, 2),
        )
        for options, expected in cases:
            with self.subTest(options=options):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = PortalProvisioner(
                        "192.0.2.1:5555", 1, pathlib.Path(temporary), **options
                    )
                    provisioner.target = self.aloha_target()
                    output = io.StringIO()
                    with mock.patch.object(sys, "stdout", output):
                        provisioner.dry_run_report({})

                report = json.loads(
                    output.getvalue().strip().removeprefix("DRY_RUN ")
                )
                self.assertEqual(report["minimum_reboots"], expected)

    def test_build_requires_the_corepattern_artifacts_without_make(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            exploit = directory / "portal-exploit"
            packages = directory / "portal-packages"
            adb_boot = directory / "portal-adb-boot"
            ota_flip = directory / "ota-flip"
            ue_flip = directory / "ue-flip"
            target = self.aloha_target()
            with (
                mock.patch(
                    "provision_portal.COREPATTERN_EXPLOIT_LOCAL", exploit
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_PACKAGES_LOCAL", packages
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_ADB_BOOT_LOCAL", adb_boot
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_OTA_FLIP_LOCAL", ota_flip
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_UE_FLIP_LOCAL", ue_flip
                ),
                mock.patch("provision_portal.subprocess.run") as run,
                mock.patch(
                    "provision_portal.android_build_environment"
                ) as environment,
            ):
                with self.assertRaisesRegex(
                    ProvisionError, "missing build output"
                ):
                    build(
                        target=target,
                        build_audio=False,
                        build_account=False,
                        build_components=False,
                        build_shizuku=False,
                        build_presence=False,
                        build_uid1000=False,
                        build_sentinel=False,
                    )
                exploit.write_bytes(b"exploit")
                packages.write_bytes(b"packages")
                adb_boot.write_bytes(b"adb-boot")
                with self.assertRaisesRegex(
                    ProvisionError, "missing build output"
                ):
                    build(
                        target=target,
                        build_audio=False,
                        build_account=False,
                        build_components=False,
                        build_shizuku=False,
                        build_presence=False,
                        build_uid1000=False,
                        build_sentinel=False,
                    )
                ota_flip.write_bytes(b"ota-flip")
                ue_flip.write_bytes(b"ue-flip")
                build(
                    target=target,
                    build_audio=False,
                    build_account=False,
                    build_components=False,
                    build_shizuku=False,
                    build_presence=False,
                    build_uid1000=False,
                    build_sentinel=False,
                )
            run.assert_not_called()
            environment.assert_not_called()

    def test_stage_pushes_the_corepattern_tools(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            exploit = directory / "portal-exploit"
            packages = directory / "portal-packages"
            adb_boot = directory / "portal-adb-boot"
            ota_flip = directory / "ota-flip"
            ue_flip = directory / "ue-flip"
            exploit.write_bytes(b"exploit")
            packages.write_bytes(b"packages")
            adb_boot.write_bytes(b"adb-boot")
            ota_flip.write_bytes(b"ota-flip")
            ue_flip.write_bytes(b"ue-flip")
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, directory
            )
            provisioner.target = self.aloha_target()
            output = io.StringIO()
            with (
                mock.patch(
                    "provision_portal.COREPATTERN_EXPLOIT_LOCAL", exploit
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_PACKAGES_LOCAL", packages
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_ADB_BOOT_LOCAL", adb_boot
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_OTA_FLIP_LOCAL", ota_flip
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_UE_FLIP_LOCAL", ue_flip
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ) as adb_run,
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.stage()

        self.assertIn(
            "corepattern_adb_boot=/data/local/tmp/portal-adb-boot",
            output.getvalue(),
        )
        self.assertIn(
            "corepattern_ota_flip=/data/local/tmp/ota-flip",
            output.getvalue(),
        )
        self.assertIn(
            "corepattern_ue_flip=/data/local/tmp/ue-flip",
            output.getvalue(),
        )
        commands = [call.args[0] for call in adb_run.call_args_list]
        self.assertEqual(
            commands,
            [
                ["push", str(exploit), "/data/local/tmp/portal-exploit"],
                ["shell", "chmod", "0755", "/data/local/tmp/portal-exploit"],
                ["push", str(packages), "/data/local/tmp/portal-packages"],
                ["shell", "chmod", "0755", "/data/local/tmp/portal-packages"],
                ["push", str(adb_boot), "/data/local/tmp/portal-adb-boot"],
                ["shell", "chmod", "0755", "/data/local/tmp/portal-adb-boot"],
                ["push", str(ota_flip), "/data/local/tmp/ota-flip"],
                ["shell", "chmod", "0755", "/data/local/tmp/ota-flip"],
                ["push", str(ue_flip), "/data/local/tmp/ue-flip"],
                ["shell", "chmod", "0755", "/data/local/tmp/ue-flip"],
            ],
        )

    def test_corepattern_runner_script_matches_the_helper_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
            )
            provisioner.target = self.aloha_target()
            names, lines = provisioner.corepattern_runner_actions()
            self.assertEqual(names, ["permission_grants"])
            self.assertEqual(lines, ["/data/local/tmp/portal-packages apply"])
            self.assertEqual(
                provisioner.corepattern_helper_script(names, lines),
                "#!/system/bin/sh\n"
                "exec 0</dev/null\n"
                "exec >>/data/local/tmp/portal-helper.log 2>&1\n"
                'echo "PORTAL_HELPER_BEGIN uid=$(id -u) '
                'actions=permission_grants"\n'
                "/data/local/tmp/portal-packages apply\n"
                'echo "PORTAL_HELPER_END rc=$?"\n'
                "sync\n",
            )
            provisioner.permission_grants_dump = True
            names, lines = provisioner.corepattern_runner_actions()
            self.assertEqual(names, ["permission_grants_dump"])
            self.assertEqual(
                lines,
                [
                    "cat /data/system/packages.xml > "
                    "/data/local/tmp/portal-packages.dump"
                ],
            )
            provisioner.permission_grants_dump = False
            provisioner.permission_grants_restore = True
            names, lines = provisioner.corepattern_runner_actions()
            self.assertEqual(names, ["permission_grants_restore"])
            self.assertEqual(
                lines, ["/data/local/tmp/portal-packages restore"]
            )
            provisioner.permission_grants_restore = False
            provisioner.permission_grant_host = (
                "com.facebook.alohaservices.presence"
            )
            provisioner.permission_grant_packages = (
                "com.facebook.alohaservices.presence"
            )
            certs = "ab" * 32 + "," + "cd" * 32
            provisioner.permission_grant_cert = certs
            names, lines = provisioner.corepattern_runner_actions()
            self.assertEqual(names, ["permission_grants"])
            self.assertEqual(
                lines,
                [
                    "export GHOSTLOCK_PERMISSION_GRANT_HOST="
                    "'com.facebook.alohaservices.presence'",
                    "export GHOSTLOCK_PERMISSION_GRANT_PACKAGES="
                    "'com.facebook.alohaservices.presence'",
                    f"export GHOSTLOCK_PERMISSION_GRANT_CERTS='{certs}'",
                    "/data/local/tmp/portal-packages apply",
                ],
            )
            self.assertEqual(
                provisioner.corepattern_helper_script(names, lines),
                "#!/system/bin/sh\n"
                "exec 0</dev/null\n"
                "exec >>/data/local/tmp/portal-helper.log 2>&1\n"
                'echo "PORTAL_HELPER_BEGIN uid=$(id -u) '
                'actions=permission_grants"\n'
                "export GHOSTLOCK_PERMISSION_GRANT_HOST="
                "'com.facebook.alohaservices.presence'\n"
                "export GHOSTLOCK_PERMISSION_GRANT_PACKAGES="
                "'com.facebook.alohaservices.presence'\n"
                f"export GHOSTLOCK_PERMISSION_GRANT_CERTS='{certs}'\n"
                "/data/local/tmp/portal-packages apply\n"
                'echo "PORTAL_HELPER_END rc=$?"\n'
                "sync\n",
            )

    def test_corepattern_runner_emits_the_wireless_adb_lines(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
            )
            provisioner.target = self.aloha_target()
            provisioner.persist_wireless_adb = True
            provisioner.uid1000_runtime_apk_remote = (
                "/data/app/dev.portal.uid1000runtime-1/base.apk"
            )
            provisioner.uid1000_runtime_library_remote = (
                "/data/app/dev.portal.uid1000runtime-1/lib/arm64/"
                "libportal_uid1000_watch.so"
            )
            names, lines = provisioner.corepattern_runner_actions()
            self.assertEqual(names, ["persistent_wireless_adb"])
            self.assertEqual(
                lines,
                [
                    "runcon u:r:init:s0 /system/bin/setprop "
                    "persist.adb.tcp.port 5555",
                    "/data/local/tmp/portal-adb-boot property",
                    "/data/local/tmp/portal-adb-boot hook "
                    "/data/local/tmp/portal-uid1000-hook.bin "
                    "/data/app/dev.portal.uid1000runtime-1/base.apk "
                    "/data/app/dev.portal.uid1000runtime-1/lib/arm64/"
                    "libportal_uid1000_watch.so || true",
                ],
            )
            self.assertEqual(
                provisioner.corepattern_helper_script(names, lines),
                "#!/system/bin/sh\n"
                "exec 0</dev/null\n"
                "exec >>/data/local/tmp/portal-helper.log 2>&1\n"
                'echo "PORTAL_HELPER_BEGIN uid=$(id -u) '
                'actions=persistent_wireless_adb"\n'
                "runcon u:r:init:s0 /system/bin/setprop "
                "persist.adb.tcp.port 5555\n"
                "/data/local/tmp/portal-adb-boot property\n"
                "/data/local/tmp/portal-adb-boot hook "
                "/data/local/tmp/portal-uid1000-hook.bin "
                "/data/app/dev.portal.uid1000runtime-1/base.apk "
                "/data/app/dev.portal.uid1000runtime-1/lib/arm64/"
                "libportal_uid1000_watch.so || true\n"
                'echo "PORTAL_HELPER_END rc=$?"\n'
                "sync\n",
            )

    def test_corepattern_runner_splits_the_wireless_adb_parts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            apk = "/data/app/dev.portal.uid1000runtime-1/base.apk"
            library = (
                "/data/app/dev.portal.uid1000runtime-1/lib/arm64/"
                "libportal_uid1000_watch.so"
            )
            hook_line = (
                "/data/local/tmp/portal-adb-boot hook "
                "/data/local/tmp/portal-uid1000-hook.bin "
                f"{apk} {library} || true"
            )
            setprop_line = (
                "runcon u:r:init:s0 /system/bin/setprop "
                "persist.adb.tcp.port 5555"
            )

            framework = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                directory,
                adb_framework_only=True,
            )
            framework.target = self.aloha_target()
            framework.uid1000_runtime_apk_remote = apk
            framework.uid1000_runtime_library_remote = library
            self.assertEqual(
                framework.corepattern_runner_actions(),
                (["persistent_wireless_adb"], [hook_line]),
            )
            framework.uid1000_runtime_apk_remote = None
            framework.uid1000_runtime_library_remote = None
            self.assertEqual(
                framework.corepattern_runner_actions(),
                (
                    ["persistent_wireless_adb"],
                    [
                        'echo "WIRELESS_ADB_BOOT_HOOK_SKIPPED '
                        'reason=runtime-paths-unavailable"'
                    ],
                ),
            )

            wireless = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                directory,
                wireless_adb_only=True,
            )
            wireless.target = self.aloha_target()
            wireless.persist_wireless_adb = True
            self.assertEqual(
                wireless.corepattern_runner_actions(),
                (
                    ["persistent_wireless_adb"],
                    [
                        setprop_line,
                        "/data/local/tmp/portal-adb-boot property",
                    ],
                ),
            )

    def test_corepattern_runner_exports_grant_options_only_when_set(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            certs = "ab" * 32 + "," + "cd" * 32
            presence = "com.facebook.alohaservices.presence"

            def runner(**options: object) -> PortalProvisioner:
                provisioner = PortalProvisioner(
                    "192.0.2.1:5555",
                    1,
                    directory,
                    permission_grants=True,
                    **options,
                )
                provisioner.target = self.aloha_target()
                return provisioner

            apply_line = "/data/local/tmp/portal-packages apply"
            host_export = (
                "export GHOSTLOCK_PERMISSION_GRANT_HOST="
                f"'{presence}'"
            )
            packages_export = (
                "export GHOSTLOCK_PERMISSION_GRANT_PACKAGES="
                f"'{presence}'"
            )
            certs_export = f"export GHOSTLOCK_PERMISSION_GRANT_CERTS='{certs}'"

            self.assertEqual(
                runner().corepattern_runner_actions()[1], [apply_line]
            )
            self.assertEqual(
                runner(permission_grant_host=presence)
                .corepattern_runner_actions()[1],
                [host_export, apply_line],
            )
            self.assertEqual(
                runner(permission_grant_packages=presence)
                .corepattern_runner_actions()[1],
                [packages_export, apply_line],
            )
            self.assertEqual(
                runner(permission_grant_cert=certs)
                .corepattern_runner_actions()[1],
                [certs_export, apply_line],
            )
            granted = runner(
                permission_grant_host=presence,
                permission_grant_packages=presence,
                permission_grant_cert=certs,
            )
            self.assertEqual(
                granted.corepattern_runner_actions()[1],
                [host_export, packages_export, certs_export, apply_line],
            )
            granted.permission_grants_dump = True
            names, lines = granted.corepattern_runner_actions()
            self.assertEqual(names, ["permission_grants_dump"])
            self.assertEqual(
                lines,
                [
                    "cat /data/system/packages.xml > "
                    "/data/local/tmp/portal-packages.dump"
                ],
            )
            granted.permission_grants_dump = False
            granted.permission_grants_restore = True
            names, lines = granted.corepattern_runner_actions()
            self.assertEqual(names, ["permission_grants_restore"])
            self.assertEqual(
                lines, ["/data/local/tmp/portal-packages restore"]
            )

    def test_ota_prep_runner_script_matches_the_proven_commands(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                ota_prep=True,
            )
            provisioner.target = self.aloha_target()
            names, lines = provisioner.corepattern_runner_actions()
            self.assertEqual(names, ["ota_prep"])
            broadcast = (
                "/system/bin/runcon u:r:shell:s0 /system/bin/am broadcast -a "
                "com.facebook.aloha.adb.OTA_CHECK_FOR_UPDATE -n "
                "com.facebook.alohaapps.settings/"
                "com.facebook.aloha.system.settings.adb.OtaIntentReceiver"
            )
            self.assertEqual(
                lines,
                [
                    "/data/local/tmp/ota-flip",
                    "/data/local/tmp/ue-flip",
                    broadcast,
                    "sleep 15",
                    broadcast,
                ],
            )
            self.assertEqual(
                provisioner.corepattern_helper_script(names, lines),
                "#!/system/bin/sh\n"
                "exec 0</dev/null\n"
                "exec >>/data/local/tmp/portal-helper.log 2>&1\n"
                'echo "PORTAL_HELPER_BEGIN uid=$(id -u) actions=ota_prep"\n'
                "/data/local/tmp/ota-flip\n"
                "/data/local/tmp/ue-flip\n"
                f"{broadcast}\n"
                "sleep 15\n"
                f"{broadcast}\n"
                'echo "PORTAL_HELPER_END rc=$?"\n'
                "sync\n",
            )

    def test_gsf_id_dump_runner_script_copies_the_gsf_database(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                gsf_id_dump=True,
            )
            provisioner.target = self.aloha_target()
            names, lines = provisioner.corepattern_runner_actions()
            self.assertEqual(names, ["gsf_id_dump"])
            copies = [
                (
                    "[ -f {source} ] && cat {source} > {destination} "
                    "|| echo GSF_DB_NOT_COPIED name={name}"
                ).format(
                    source=(
                        "/data/data/com.google.android.gsf/databases/" + name
                    ),
                    destination=destination,
                    name=name,
                )
                for name, destination in (
                    ("gservices.db", "/data/local/tmp/portal-gsf-db"),
                    ("gservices.db-wal", "/data/local/tmp/portal-gsf-db-wal"),
                )
            ]
            self.assertEqual(
                lines,
                ["previous_rc=$?"]
                + copies
                + ["echo GSF_DB_DONE", '(exit "$previous_rc")'],
            )
            script = provisioner.corepattern_helper_script(names, lines)
            for line in copies:
                self.assertIn(line + "\n", script)
            self.assertIn("actions=gsf_id_dump", script)

    def test_corepattern_grant_options_notice_tracks_only_unported_options(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                permission_grant_host="com.facebook.alohaservices.presence",
                permission_grant_packages=(
                    "com.facebook.alohaservices.presence"
                ),
                permission_grant_cert="ab" * 32 + "," + "cd" * 32,
            )
            provisioner.target = self.aloha_target()
            self.assertNotIn(
                "COREPATTERN_GRANT_OPTIONS_UNUSED",
                self.corepattern_exploit_output(provisioner),
            )
            provisioner.permission_grant_remove_host_pastsigs = True
            remove_output = self.corepattern_exploit_output(provisioner)
            self.assertIn("COREPATTERN_GRANT_OPTIONS_UNUSED", remove_output)
            self.assertIn(
                "note=portal-packages applies its own grant set",
                remove_output,
            )

    def corepattern_exploit_output(
        self, provisioner: PortalProvisioner
    ) -> str:
        boot_id = "11111111-1111-1111-1111-111111111111"
        output = io.StringIO()
        with (
            mock.patch.object(provisioner, "prepare_corepattern_files"),
            mock.patch.object(provisioner, "install_corepattern_runner"),
            mock.patch.object(provisioner, "start_corepattern_exploit"),
            mock.patch.object(
                provisioner,
                "adb_run",
                return_value=subprocess.CompletedProcess(
                    [], 0, boot_id + "\n"
                ),
            ),
            mock.patch.object(
                provisioner,
                "wait_corepattern_helper",
                return_value=(True, "ok"),
            ),
            mock.patch.object(sys, "stdout", output),
        ):
            self.assertTrue(provisioner.corepattern_exploit(1))
        return output.getvalue()

    def test_corepattern_helper_outcome_requires_the_grant_result(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
            )
            provisioner.target = self.aloha_target()
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "PORTAL_HELPER_END rc=0\n", None
                ),
                (False, "the helper did not report the grant result"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "portal-packages: apply ok=1\n"
                    "PORTAL_HELPER_END rc=0\n",
                    None,
                ),
                (True, "ok"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "portal-packages: check ok=1 present=1\n"
                    "PORTAL_HELPER_END rc=0\n",
                    None,
                ),
                (True, "ok"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "portal-packages: apply ok=1\n"
                    "PORTAL_HELPER_END rc=1\n",
                    None,
                ),
                (False, "the helper exited with rc=1"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "PORTAL_HELPER_END rc=zero\n", None
                ),
                (False, "the helper end marker is malformed"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome("", None),
                (False, "the helper log has no end marker"),
            )
            provisioner.permission_grants_dump = True
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "PORTAL_HELPER_END rc=0\n", 0
                ),
                (False, "the packages.xml dump is empty"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "PORTAL_HELPER_END rc=0\n", None
                ),
                (False, "the packages.xml dump was not written"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "PORTAL_HELPER_END rc=0\n", 4096
                ),
                (True, "ok"),
            )

    def test_corepattern_restore_outcome_requires_the_restore_line(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                permission_grants_restore=True,
            )
            provisioner.target = self.aloha_target()
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "PORTAL_HELPER_END rc=0\n", None
                ),
                (False, "the helper did not report the packages.xml restore"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "portal-packages: failed reason=backup\n"
                    "PORTAL_HELPER_END rc=0\n",
                    None,
                ),
                (False, "the helper did not report the packages.xml restore"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "portal-packages: restore ok=1 bytes=4096\n"
                    "PORTAL_HELPER_END rc=0\n",
                    None,
                ),
                (True, "ok"),
            )

    def test_a_restore_with_ota_prep_still_checks_the_restore_line(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                permission_grants_restore=True,
                ota_prep=True,
            )
            provisioner.target = self.aloha_target()
            ota_ok = (
                "OTA_FLIP ok mode=apply pid=1 site=0x0 was=0x2a0003f8 "
                "now=0x320003f8 changed=1 vaddr=0x19f78\n"
            )
            ue_ok = (
                "UE_FLIP ok mode=apply pid=2 site=0x0 was=0x54000cca "
                "now=0x14000066 changed=1 vaddr=0x3a90c\n"
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "portal-packages: failed reason=backup\n"
                    + ota_ok
                    + ue_ok
                    + "PORTAL_HELPER_END rc=0\n",
                    None,
                ),
                (False, "the helper did not report the packages.xml restore"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "portal-packages: restore ok=1 bytes=4096\n"
                    + ota_ok
                    + ue_ok
                    + "PORTAL_HELPER_END rc=0\n",
                    None,
                ),
                (True, "ok"),
            )

    def test_corepattern_helper_outcome_judges_the_wireless_adb_lines(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
            )
            provisioner.target = self.aloha_target()
            provisioner.persist_wireless_adb = True
            property_line = (
                "portal-adb-boot: property ok=1 value=5555 action=append\n"
            )
            provisioner.adb_framework_boot_configured = True
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    property_line + "PORTAL_HELPER_END rc=0\n", None
                ),
                (True, "ok"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "PORTAL_HELPER_END rc=0\n", None
                ),
                (False, "the helper did not report the wireless ADB property"),
            )
            provisioner.adb_framework_boot_configured = False
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    property_line
                    + "portal-adb-boot: hook ok=1 action=patch config=0x200\n"
                    + "PORTAL_HELPER_END rc=0\n",
                    None,
                ),
                (True, "ok"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    property_line
                    + "portal-adb-boot: hook ok=0 reason=size\n"
                    + "PORTAL_HELPER_END rc=0\n",
                    None,
                ),
                (
                    False,
                    "the helper refused the ADB boot hook: reason=size",
                ),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    property_line
                    + "WIRELESS_ADB_BOOT_HOOK_SKIPPED "
                    "reason=runtime-paths-unavailable\n"
                    + "PORTAL_HELPER_END rc=0\n",
                    None,
                ),
                (True, "ok"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    property_line + "PORTAL_HELPER_END rc=0\n", None
                ),
                (False, "the helper did not report the ADB boot hook result"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    property_line
                    + "portal-adb-boot: failed step=3 reason=open\n"
                    + "PORTAL_HELPER_END rc=0\n",
                    None,
                ),
                (False, "the helper did not report the ADB boot hook result"),
            )

    def test_ota_prep_outcome_requires_both_flip_lines(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                ota_prep=True,
            )
            provisioner.target = self.aloha_target()
            ota_ok = (
                "OTA_FLIP info mode=apply pid=1 first_map=0x0 site=0x0 "
                "vaddr=0x19f78\n"
                "OTA_FLIP ok mode=apply pid=1 site=0x0 was=0x2a0003f8 "
                "now=0x320003f8 changed=1 vaddr=0x19f78\n"
            )
            ue_ok = (
                "UE_FLIP ok mode=apply pid=2 site=0x0 was=0x54000cca "
                "now=0x14000066 changed=1 vaddr=0x3a90c\n"
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    ota_ok + ue_ok + "PORTAL_HELPER_END rc=0\n", None
                ),
                (True, "ok"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    ue_ok + "PORTAL_HELPER_END rc=0\n", None
                ),
                (False, "the helper did not report the otad cert flip"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    ota_ok + "PORTAL_HELPER_END rc=0\n", None
                ),
                (False, "the helper did not report the update_engine flip"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    "OTA_FLIP fail mode=apply reason=site-mismatch "
                    "site=0x0 got=0x0\n"
                    + ue_ok
                    + "PORTAL_HELPER_END rc=0\n",
                    None,
                ),
                (False, "the helper did not report the otad cert flip"),
            )
            self.assertEqual(
                provisioner.corepattern_helper_outcome(
                    ota_ok
                    + "UE_FLIP fail mode=apply "
                    "reason=update-engine-not-found "
                    "image=/system/bin/update_engine\n"
                    + "PORTAL_HELPER_END rc=0\n",
                    None,
                ),
                (False, "the helper did not report the update_engine flip"),
            )

    def test_corepattern_arm_failure_ignores_retries_and_reports_a_give_up(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            self.assertEqual(provisioner.corepattern_arm_failure("", False), "")
            self.assertEqual(
                provisioner.corepattern_arm_failure(
                    "[-] stage 5: attempt 0 did not plant; retrying\n",
                    False,
                ),
                "",
            )
            self.assertEqual(
                provisioner.corepattern_arm_failure(
                    "[!] stage 5: the keep list is full, so descriptor 3 is "
                    "left open unrecorded\n",
                    False,
                ),
                "",
            )
            self.assertEqual(
                provisioner.corepattern_arm_failure(
                    "[!] stage 5: could not point the free slot at "
                    "0xffffffbffe7fc000, so the write did not happen and the "
                    "chain is as the release left it\n"
                    "[-] stage 5: attempt 0 did not complete\n",
                    False,
                ),
                "",
            )
            self.assertEqual(
                provisioner.corepattern_arm_failure(
                    "[-] stage 5: /data/local/tmp/portal-helper.log did not "
                    "change after 120 s, so the helper did not run\n",
                    True,
                ),
                "the exploit stopped: [-] stage 5: "
                "/data/local/tmp/portal-helper.log did not change after 120 s, "
                "so the helper did not run",
            )
            self.assertIn(
                "stopping",
                provisioner.corepattern_arm_failure(
                    "[-] stage 5: stopping before the writes were "
                    "confirmed\n",
                    False,
                ),
            )
            self.assertIn(
                "did not land",
                provisioner.corepattern_arm_failure(
                    "[!] stage 5: the selinux_enforcing write did not land; "
                    "stopping before the crash\n",
                    False,
                ),
            )
            self.assertIn(
                "before it armed",
                provisioner.corepattern_arm_failure("DONE\n", False),
            )
            self.assertEqual(
                provisioner.corepattern_arm_failure("DONE\n", True), ""
            )

    def test_corepattern_prepare_warms_the_tools_for_each_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
            )
            provisioner.target = self.aloha_target()
            output = io.StringIO()
            with (
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ) as adb_run,
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.prepare_corepattern_files()

        self.assertIn(
            "COREPATTERN_ADB_BOOT_WARM path=/data/local/tmp/portal-adb-boot",
            output.getvalue(),
        )
        self.assertIn(
            "COREPATTERN_OTA_FLIP_WARM path=/data/local/tmp/ota-flip",
            output.getvalue(),
        )
        self.assertIn(
            "COREPATTERN_UE_FLIP_WARM path=/data/local/tmp/ue-flip",
            output.getvalue(),
        )
        commands = [call.args[0] for call in adb_run.call_args_list]
        self.assertEqual(
            commands,
            [
                [
                    "shell",
                    "rm",
                    "-f",
                    "/data/local/tmp/portal-helper.log",
                    "/data/local/tmp/portal-arm.log",
                    "/data/local/tmp/portal-packages.bak.tmp",
                    "/data/local/tmp/portal-packages.new",
                    "/data/local/tmp/portal-properties.new",
                ],
                [
                    "shell",
                    "touch",
                    "/data/local/tmp/portal-helper.log",
                    "/data/local/tmp/portal-arm.log",
                    "/data/local/tmp/portal-packages.bak.tmp",
                    "/data/local/tmp/portal-packages.new",
                    "/data/local/tmp/portal-properties.new",
                ],
                ["shell", "touch", "/data/local/tmp/portal-packages.bak"],
                [
                    "shell",
                    "chmod",
                    "666",
                    "/data/local/tmp/portal-helper.log",
                    "/data/local/tmp/portal-arm.log",
                    "/data/local/tmp/portal-packages.bak.tmp",
                    "/data/local/tmp/portal-packages.new",
                    "/data/local/tmp/portal-properties.new",
                    "/data/local/tmp/portal-packages.bak",
                ],
                [
                    "shell",
                    "cp",
                    "/data/local/tmp/portal-packages",
                    "/data/local/tmp/portal-packages.warm",
                ],
                [
                    "shell",
                    "mv",
                    "-f",
                    "/data/local/tmp/portal-packages.warm",
                    "/data/local/tmp/portal-packages",
                ],
                ["shell", "chmod", "0755", "/data/local/tmp/portal-packages"],
                ["shell", "sync"],
                [
                    "shell",
                    "cp",
                    "/data/local/tmp/portal-adb-boot",
                    "/data/local/tmp/portal-adb-boot.warm",
                ],
                [
                    "shell",
                    "mv",
                    "-f",
                    "/data/local/tmp/portal-adb-boot.warm",
                    "/data/local/tmp/portal-adb-boot",
                ],
                ["shell", "chmod", "0755", "/data/local/tmp/portal-adb-boot"],
                ["shell", "sync"],
                [
                    "shell",
                    "cp",
                    "/data/local/tmp/ota-flip",
                    "/data/local/tmp/ota-flip.warm",
                ],
                [
                    "shell",
                    "mv",
                    "-f",
                    "/data/local/tmp/ota-flip.warm",
                    "/data/local/tmp/ota-flip",
                ],
                ["shell", "chmod", "0755", "/data/local/tmp/ota-flip"],
                ["shell", "sync"],
                [
                    "shell",
                    "cp",
                    "/data/local/tmp/ue-flip",
                    "/data/local/tmp/ue-flip.warm",
                ],
                [
                    "shell",
                    "mv",
                    "-f",
                    "/data/local/tmp/ue-flip.warm",
                    "/data/local/tmp/ue-flip",
                ],
                ["shell", "chmod", "0755", "/data/local/tmp/ue-flip"],
                ["shell", "sync"],
            ],
        )

    def test_corepattern_prepare_makes_the_gsf_database_copies_fresh(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                gsf_id_dump=True,
            )
            provisioner.target = self.aloha_target()
            with mock.patch.object(
                provisioner,
                "adb_run",
                return_value=subprocess.CompletedProcess([], 0, ""),
            ) as adb_run:
                provisioner.prepare_corepattern_files()

        commands = [call.args[0] for call in adb_run.call_args_list]
        remove = next(c for c in commands if c[:3] == ["shell", "rm", "-f"])
        touch = next(c for c in commands if c[:2] == ["shell", "touch"])
        chmod = next(
            c for c in commands if c[:3] == ["shell", "chmod", "666"]
        )
        for path in (
            "/data/local/tmp/portal-gsf-db",
            "/data/local/tmp/portal-gsf-db-wal",
        ):
            self.assertIn(path, remove)
            self.assertIn(path, touch)
            self.assertIn(path, chmod)

    def test_corepattern_prepare_warms_the_hook_blob_for_each_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
            )
            provisioner.target = self.aloha_target()
            provisioner.persist_wireless_adb = True
            provisioner.uid1000_runtime_apk_remote = (
                "/data/app/dev.portal.uid1000runtime-1/base.apk"
            )
            provisioner.uid1000_runtime_library_remote = (
                "/data/app/dev.portal.uid1000runtime-1/lib/arm64/"
                "libportal_uid1000_watch.so"
            )
            with mock.patch.object(
                provisioner,
                "adb_run",
                return_value=subprocess.CompletedProcess([], 0, ""),
            ) as adb_run:
                provisioner.prepare_corepattern_files()

        commands = [call.args[0] for call in adb_run.call_args_list]
        self.assertEqual(
            commands[-1],
            ["shell", "cat", "/data/local/tmp/portal-uid1000-hook.bin"],
        )

    def test_corepattern_prepare_fails_clearly_when_the_warm_copy_fails(
        self,
    ) -> None:
        for remote, label in (
            ("/data/local/tmp/portal-packages", "portal-packages"),
            ("/data/local/tmp/portal-adb-boot", "portal-adb-boot"),
            ("/data/local/tmp/ota-flip", "ota-flip"),
            ("/data/local/tmp/ue-flip", "ue-flip"),
        ):
            with self.subTest(remote=remote):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = PortalProvisioner(
                        "192.0.2.1:5555",
                        1,
                        pathlib.Path(temporary),
                        permission_grants=True,
                    )
                    provisioner.target = self.aloha_target()

                    def adb_run(arguments, timeout=None, check=False):
                        if arguments[:3] == ["shell", "cp", remote]:
                            raise ProvisionError(
                                f"command failed (1): adb shell cp {remote} "
                                f"{remote}.warm\n"
                                "cp: read-only file system\n"
                            )
                        return subprocess.CompletedProcess(arguments, 0, "")

                    with mock.patch.object(
                        provisioner, "adb_run", side_effect=adb_run
                    ):
                        with self.assertRaisesRegex(
                            ProvisionError,
                            f"could not warm the corepattern {label} copy",
                        ):
                            provisioner.prepare_corepattern_files()

    def test_corepattern_wait_fails_fast_when_the_device_reboots(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            provisioner.target = self.aloha_target()
            boot_before = "11111111-1111-1111-1111-111111111111"
            boot_after = "22222222-2222-2222-2222-222222222222"

            def adb_run(arguments, timeout=None, check=False):
                if arguments[2] == "/data/local/tmp/portal-arm.log":
                    return subprocess.CompletedProcess(arguments, 0, "")
                if arguments[2] == "/data/local/tmp/portal-helper.log":
                    return subprocess.CompletedProcess(arguments, 0, "")
                return subprocess.CompletedProcess(
                    arguments, 0, boot_after + "\n"
                )

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch("provision_portal.time.sleep") as sleep,
            ):
                ok, reason = provisioner.wait_corepattern_helper(
                    1, boot_before
                )

        self.assertFalse(ok)
        self.assertEqual(reason, "the device rebooted during the run")
        sleep.assert_not_called()

    def test_corepattern_wait_tolerates_transient_adb_failures(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            provisioner.target = self.aloha_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            helper_reads = 0

            def adb_run(arguments, timeout=None, check=False):
                nonlocal helper_reads
                if arguments[2] == "/data/local/tmp/portal-arm.log":
                    return subprocess.CompletedProcess(
                        arguments, 0, COREPATTERN_ARMED_MARKER + "\n"
                    )
                if arguments[2] == "/data/local/tmp/portal-helper.log":
                    helper_reads += 1
                    if helper_reads == 1:
                        return subprocess.CompletedProcess(arguments, 0, "")
                    return subprocess.CompletedProcess(
                        arguments,
                        0,
                        "portal-packages: apply ok=1\n"
                        "PORTAL_HELPER_END rc=0\n",
                    )
                raise ProvisionError("command timed out: boot id read")

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch("provision_portal.time.sleep") as sleep,
            ):
                ok, reason = provisioner.wait_corepattern_helper(1, boot_id)

        self.assertTrue(ok)
        self.assertEqual(reason, "ok")
        sleep.assert_called_once()

    def test_corepattern_exploit_snapshots_the_boot_id_before_starting(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
            )
            provisioner.target = self.aloha_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            seen = []

            def adb_run(arguments, timeout=None, check=False):
                seen.append(list(arguments))
                return subprocess.CompletedProcess(arguments, 0, boot_id + "\n")

            def start() -> None:
                seen.append(["start"])

            with (
                mock.patch.object(provisioner, "prepare_corepattern_files"),
                mock.patch.object(provisioner, "install_corepattern_runner"),
                mock.patch.object(
                    provisioner, "start_corepattern_exploit", side_effect=start
                ),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(
                    provisioner,
                    "wait_corepattern_helper",
                    return_value=(True, "ok"),
                ) as wait,
            ):
                self.assertTrue(provisioner.corepattern_exploit(1))

        boot_read = ["shell", "cat", "/proc/sys/kernel/random/boot_id"]
        self.assertIn(boot_read, seen)
        self.assertLess(seen.index(boot_read), seen.index(["start"]))
        wait.assert_called_once_with(1, boot_id)
        self.assertIn(["reboot"], seen)

    def test_corepattern_start_accepts_a_timeout_when_the_exploit_runs(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            output = io.StringIO()
            seen: list[list[str]] = []

            def adb_run(arguments, timeout=None, check=False):
                seen.append(list(arguments))
                if arguments[1] == "pidof":
                    return subprocess.CompletedProcess(arguments, 0, "4242\n")
                raise ProvisionError("command timed out: adb shell ...")

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.start_corepattern_exploit()

        self.assertIn(["shell", "pidof", "portal-exploit"], seen)
        self.assertIn("COREPATTERN_START_DETACHED", output.getvalue())
        self.assertIn(
            "COREPATTERN_EXPLOIT_STARTED seconds=1500", output.getvalue()
        )

    def test_corepattern_start_refuses_a_timeout_with_no_exploit_running(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            output = io.StringIO()

            def adb_run(arguments, timeout=None, check=False):
                if arguments[1] == "pidof":
                    return subprocess.CompletedProcess(
                        arguments, 1, "error: cannot connect to daemon\n"
                    )
                raise ProvisionError("command timed out: adb shell ...")

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(sys, "stdout", output),
            ):
                with self.assertRaises(ProvisionError) as raised:
                    provisioner.start_corepattern_exploit()

        self.assertIn("did not start", str(raised.exception))
        self.assertIn("timed out", str(raised.exception))
        self.assertNotIn("COREPATTERN_EXPLOIT_STARTED", output.getvalue())

    def test_corepattern_start_refuses_an_adb_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            output = io.StringIO()

            def adb_run(arguments, timeout=None, check=False):
                return subprocess.CompletedProcess(
                    arguments, 1, "error: cannot connect to daemon\n"
                )

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(sys, "stdout", output),
            ):
                with self.assertRaises(ProvisionError) as raised:
                    provisioner.start_corepattern_exploit()

        self.assertIn("did not start", str(raised.exception))
        self.assertIn("rc=1", str(raised.exception))
        self.assertNotIn("COREPATTERN_EXPLOIT_STARTED", output.getvalue())

    def test_corepattern_pidof_read_is_retried_after_a_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            output = io.StringIO()
            pidof_calls = 0

            def adb_run(arguments, timeout=None, check=False):
                nonlocal pidof_calls
                if arguments[1] == "pidof":
                    pidof_calls += 1
                    if pidof_calls == 1:
                        raise ProvisionError("command timed out: adb shell ...")
                    return subprocess.CompletedProcess(arguments, 0, "4242\n")
                raise ProvisionError("command timed out: adb shell ...")

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.start_corepattern_exploit()

        self.assertEqual(pidof_calls, 2)
        self.assertIn("COREPATTERN_PIDOF_RETRY attempt=1", output.getvalue())
        self.assertIn("COREPATTERN_START_DETACHED", output.getvalue())
        self.assertIn("COREPATTERN_EXPLOIT_STARTED", output.getvalue())

    def test_corepattern_pidof_read_is_retried_after_an_adb_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            output = io.StringIO()
            pidof_calls = 0

            def adb_run(arguments, timeout=None, check=False):
                nonlocal pidof_calls
                if arguments[1] == "pidof":
                    pidof_calls += 1
                    if pidof_calls == 1:
                        return subprocess.CompletedProcess(
                            arguments, 1, "error: cannot connect to daemon\n"
                        )
                    return subprocess.CompletedProcess(arguments, 0, "4242\n")
                raise ProvisionError("command timed out: adb shell ...")

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.start_corepattern_exploit()

        self.assertEqual(pidof_calls, 2)
        self.assertIn("COREPATTERN_PIDOF_RETRY attempt=1", output.getvalue())
        self.assertIn("COREPATTERN_EXPLOIT_STARTED", output.getvalue())

    def test_corepattern_pidof_read_gives_up_after_the_bounded_attempts(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            output = io.StringIO()
            pidof_calls = 0

            def adb_run(arguments, timeout=None, check=False):
                nonlocal pidof_calls
                if arguments[1] == "pidof":
                    pidof_calls += 1
                raise ProvisionError("command timed out: adb shell ...")

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(sys, "stdout", output),
            ):
                with self.assertRaises(ProvisionError) as raised:
                    provisioner.start_corepattern_exploit()

        self.assertEqual(pidof_calls, COREPATTERN_PIDOF_ATTEMPTS)
        self.assertIn("COREPATTERN_PIDOF_FAILED", output.getvalue())
        self.assertIn("did not start", str(raised.exception))
        self.assertNotIn("COREPATTERN_EXPLOIT_STARTED", output.getvalue())

    def test_corepattern_pidof_empty_answer_ends_the_check(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            output = io.StringIO()
            pidof_calls = 0

            def adb_run(arguments, timeout=None, check=False):
                nonlocal pidof_calls
                if arguments[1] == "pidof":
                    pidof_calls += 1
                    return subprocess.CompletedProcess(arguments, 1, "")
                raise ProvisionError("command timed out: adb shell ...")

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(sys, "stdout", output),
            ):
                with self.assertRaises(ProvisionError) as raised:
                    provisioner.start_corepattern_exploit()

        self.assertEqual(pidof_calls, 1)
        self.assertNotIn("COREPATTERN_PIDOF_RETRY", output.getvalue())
        self.assertIn("did not start", str(raised.exception))

    def test_corepattern_start_builds_the_command_from_the_constants(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            output = io.StringIO()
            seen: list[list[str]] = []
            remote = "/data/local/tmp/portal-exploit-probe"
            directory = "/data/local/tmp/portal-exploit-probe-dir"
            process = "portal-exploit-probe-process"
            seconds = 77

            def adb_run(arguments, timeout=None, check=False):
                seen.append(list(arguments))
                if arguments[1] == "pidof":
                    return subprocess.CompletedProcess(arguments, 0, "4242\n")
                raise ProvisionError("command timed out: adb shell ...")

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch("provision_portal.COREPATTERN_EXPLOIT_REMOTE", remote),
                mock.patch(
                    "provision_portal.COREPATTERN_EXPLOIT_DIRECTORY", directory
                ),
                mock.patch(
                    "provision_portal.COREPATTERN_EXPLOIT_PROCESS", process
                ),
                mock.patch("provision_portal.COREPATTERN_EXPLOIT_SECONDS", seconds),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.start_corepattern_exploit()

        command = next(
            arguments[1]
            for arguments in seen
            if arguments[1].startswith("cd ")
        )
        self.assertIn(f"cd {directory} &&", command)
        self.assertIn(remote, command)
        self.assertIn(f"--seconds {seconds}", command)
        self.assertNotIn("./portal-exploit", command)
        self.assertIn(["shell", "pidof", process], seen)
        self.assertIn(
            f"COREPATTERN_EXPLOIT_STARTED seconds={seconds}",
            output.getvalue(),
        )

    def test_corepattern_exploit_fails_the_attempt_when_the_exploit_did_not_start(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
            )
            provisioner.target = self.aloha_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            output = io.StringIO()

            def adb_run(arguments, timeout=None, check=False):
                if len(arguments) > 1 and arguments[1].startswith(
                    "cd /data/local/tmp"
                ):
                    return subprocess.CompletedProcess(
                        arguments, 1, "error: cannot connect to daemon\n"
                    )
                return subprocess.CompletedProcess(
                    arguments, 0, boot_id + "\n"
                )

            with (
                mock.patch.object(provisioner, "prepare_corepattern_files"),
                mock.patch.object(provisioner, "install_corepattern_runner"),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(
                    provisioner, "wait_corepattern_helper"
                ) as wait,
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", output),
            ):
                self.assertFalse(provisioner.corepattern_exploit(1))

        wait.assert_not_called()
        self.assertIn("the exploit did not start", output.getvalue())
        self.assertIn("early_failure=1", output.getvalue())
        self.assertNotIn("COREPATTERN_EXPLOIT_STARTED", output.getvalue())

    def test_ota_prep_success_keeps_the_armed_exploit_running(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                ota_prep=True,
            )
            provisioner.target = self.aloha_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            seen = []
            output = io.StringIO()

            def adb_run(arguments, timeout=None, check=False):
                seen.append(list(arguments))
                return subprocess.CompletedProcess(arguments, 0, boot_id + "\n")

            with (
                mock.patch.object(provisioner, "prepare_corepattern_files"),
                mock.patch.object(provisioner, "install_corepattern_runner"),
                mock.patch.object(provisioner, "start_corepattern_exploit"),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(
                    provisioner,
                    "wait_corepattern_helper",
                    return_value=(True, "ok"),
                ),
                mock.patch.object(sys, "stdout", output),
            ):
                self.assertTrue(provisioner.corepattern_exploit(1))

        self.assertNotIn(["reboot"], seen)
        self.assertIn("COREPATTERN_OTA_PREP_KEEP_ARMED", output.getvalue())

    def test_ota_prep_failure_keeps_the_clean_retry_reboot(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                ota_prep=True,
            )
            provisioner.target = self.aloha_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            seen = []
            output = io.StringIO()

            def adb_run(arguments, timeout=None, check=False):
                seen.append(list(arguments))
                return subprocess.CompletedProcess(arguments, 0, boot_id + "\n")

            with (
                mock.patch.object(provisioner, "prepare_corepattern_files"),
                mock.patch.object(provisioner, "install_corepattern_runner"),
                mock.patch.object(provisioner, "start_corepattern_exploit"),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(
                    provisioner,
                    "wait_corepattern_helper",
                    return_value=(False, "timeout"),
                ),
                mock.patch.object(sys, "stdout", output),
            ):
                self.assertFalse(provisioner.corepattern_exploit(1))

        self.assertIn(["reboot"], seen)
        self.assertNotIn("COREPATTERN_OTA_PREP_KEEP_ARMED", output.getvalue())

    def test_ota_prep_provision_returns_after_one_boot(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, directory, ota_prep=True
            )
            target = self.aloha_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            states: list[str] = []
            output = io.StringIO()
            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess(
                        [], 1, boot_id + "\n"
                    ),
                ),
                mock.patch.object(provisioner, "stage"),
                mock.patch("provision_portal.build"),
                mock.patch.object(
                    provisioner, "corepattern_exploit", return_value=True
                ) as exploit,
                mock.patch.object(
                    provisioner,
                    "write_state",
                    side_effect=lambda status, *rest: states.append(status),
                ),
                mock.patch.object(provisioner, "reboot") as reboot,
                mock.patch.object(
                    provisioner, "connect_after_reboot"
                ) as connect_after_reboot,
                mock.patch.object(
                    provisioner, "verify_across_two_reboots"
                ) as verify,
                mock.patch.dict(
                    os.environ, {"PORTAL_SKIP_CLEAN_BOOT": "1"}
                ),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.target = target
                provisioner.provision()

        exploit.assert_called_once_with(1)
        reboot.assert_not_called()
        connect_after_reboot.assert_not_called()
        verify.assert_not_called()
        self.assertEqual(states, ["pending", "complete"])
        self.assertIn(
            f"OTA_PREP_INSTALLED boot_id={boot_id} flips=2 trigger=2 "
            "next=ready",
            output.getvalue(),
        )

    def test_gsf_id_dump_provision_finishes_without_verification_restarts(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, directory, gsf_id_dump=True
            )
            target = self.aloha_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            states: list[str] = []
            output = io.StringIO()
            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess(
                        [], 1, boot_id + "\n"
                    ),
                ),
                mock.patch.object(provisioner, "stage"),
                mock.patch("provision_portal.build"),
                mock.patch.object(
                    provisioner, "corepattern_exploit", return_value=True
                ),
                mock.patch.object(
                    provisioner,
                    "write_state",
                    side_effect=lambda status, *rest: states.append(status),
                ),
                mock.patch.object(provisioner, "reboot") as reboot,
                mock.patch.object(
                    provisioner, "connect_after_reboot", return_value=boot_id
                ),
                mock.patch.object(
                    provisioner, "verify_across_two_reboots"
                ) as verify,
                mock.patch.dict(
                    os.environ, {"PORTAL_SKIP_CLEAN_BOOT": "1"}
                ),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.target = target
                provisioner.provision()

        reboot.assert_not_called()
        verify.assert_not_called()
        self.assertEqual(states, ["pending", "complete"])

    def test_ota_prep_with_persistent_wireless_adb_installs_the_property(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                directory,
                persistent_wireless_adb=True,
                ota_prep=True,
            )
            target = self.aloha_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            output = io.StringIO()
            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess(
                        [], 1, boot_id + "\n"
                    ),
                ),
                mock.patch.object(provisioner, "stage"),
                mock.patch("provision_portal.build"),
                mock.patch.object(
                    provisioner,
                    "adb_framework_boot_preflight",
                    side_effect=[False, True],
                ),
                mock.patch.object(
                    provisioner, "disable_adb_authorization_timeout"
                ),
                mock.patch.object(provisioner, "prepare_corepattern_files"),
                mock.patch.object(
                    provisioner, "install_corepattern_runner"
                ) as runner,
                mock.patch.object(provisioner, "start_corepattern_exploit"),
                mock.patch.object(
                    provisioner,
                    "wait_corepattern_helper",
                    return_value=(True, "ok"),
                ),
                mock.patch.object(provisioner, "write_state"),
                mock.patch.object(provisioner, "reboot") as reboot,
                mock.patch.object(
                    provisioner, "connect_after_reboot"
                ) as connect_after_reboot,
                mock.patch.object(
                    provisioner, "verify_across_two_reboots"
                ) as verify,
                mock.patch("provision_portal.PortalProvisioner") as nested,
                mock.patch.dict(
                    os.environ, {"PORTAL_SKIP_CLEAN_BOOT": "1"}
                ),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.target = target
                provisioner.provision()

        action_names, action_lines = runner.call_args.args
        self.assertEqual(
            action_names, ["persistent_wireless_adb", "ota_prep"]
        )
        self.assertIn(
            "runcon u:r:init:s0 /system/bin/setprop "
            "persist.adb.tcp.port 5555",
            action_lines,
        )
        self.assertIn(
            "/data/local/tmp/portal-adb-boot property", action_lines
        )
        self.assertIn("/data/local/tmp/ota-flip", action_lines)
        self.assertEqual(
            [
                call.kwargs.get("wireless_adb_only")
                for call in nested.call_args_list
            ],
            [None],
        )
        self.assertEqual(
            [
                call.kwargs.get("adb_framework_only")
                for call in nested.call_args_list
            ],
            [True],
        )
        reboot.assert_not_called()
        connect_after_reboot.assert_not_called()
        verify.assert_not_called()
        self.assertIn("OTA_PREP_INSTALLED", output.getvalue())

    def test_permission_grants_dump_and_restore_report_their_own_marker(
        self,
    ) -> None:
        cases = (
            (
                {"permission_grants_dump": True},
                "PERMISSION_GRANTS_DUMPED boot_id={boot_id} next=ready "
                "path=/data/local/tmp/portal-packages.dump",
            ),
            (
                {"permission_grants_restore": True},
                "PERMISSION_GRANTS_RESTORED boot_id={boot_id} next=ready "
                "note=packages.xml put back",
            ),
        )
        for extra, marker in cases:
            with self.subTest(marker=marker.split(" ")[0]):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = PortalProvisioner(
                        "192.0.2.1:5555",
                        1,
                        pathlib.Path(temporary),
                        permission_grants=True,
                        **extra,
                    )
                    target = self.aloha_target()
                    boot_id = "11111111-1111-1111-1111-111111111111"
                    output = io.StringIO()
                    with (
                        mock.patch.object(provisioner, "connect"),
                        mock.patch.object(
                            provisioner, "verify_target", return_value=target
                        ),
                        mock.patch.object(
                            provisioner,
                            "adb_run",
                            return_value=subprocess.CompletedProcess(
                                [], 1, boot_id + "\n"
                            ),
                        ),
                        mock.patch.object(provisioner, "stage"),
                        mock.patch("provision_portal.build"),
                        mock.patch.object(
                            provisioner, "corepattern_exploit", return_value=True
                        ),
                        mock.patch.object(provisioner, "write_state"),
                        mock.patch.object(provisioner, "reboot"),
                        mock.patch.object(
                            provisioner,
                            "connect_after_reboot",
                            return_value=boot_id,
                        ),
                        mock.patch.object(
                            provisioner, "verify_across_two_reboots"
                        ),
                        mock.patch.dict(
                            os.environ, {"PORTAL_SKIP_CLEAN_BOOT": "1"}
                        ),
                        mock.patch.object(sys, "stdout", output),
                    ):
                        provisioner.target = target
                        provisioner.provision()

                text = output.getvalue()
                self.assertIn(marker.format(boot_id=boot_id), text)
                self.assertNotIn("PERMISSION_GRANTS_INSTALLED", text)

    def test_a_corepattern_grant_run_with_both_flags_reports_both_actions(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                permission_grants_dump=True,
                permission_grants_restore=True,
            )
            target = self.aloha_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            output = io.StringIO()
            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess(
                        [], 1, boot_id + "\n"
                    ),
                ),
                mock.patch.object(provisioner, "stage"),
                mock.patch("provision_portal.build"),
                mock.patch.object(
                    provisioner, "corepattern_exploit", return_value=True
                ),
                mock.patch.object(provisioner, "write_state"),
                mock.patch.object(provisioner, "reboot"),
                mock.patch.object(
                    provisioner,
                    "connect_after_reboot",
                    return_value=boot_id,
                ),
                mock.patch.object(
                    provisioner, "verify_across_two_reboots"
                ),
                mock.patch.dict(
                    os.environ, {"PORTAL_SKIP_CLEAN_BOOT": "1"}
                ),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.target = target
                provisioner.provision()

            text = output.getvalue()
            self.assertIn(
                "PERMISSION_GRANTS_DUMPED "
                f"boot_id={boot_id} next=ready "
                "path=/data/local/tmp/portal-packages.dump",
                text,
            )
            self.assertIn(
                "PERMISSION_GRANTS_RESTORED "
                f"boot_id={boot_id} next=ready "
                "note=packages.xml put back",
                text,
            )
            self.assertNotIn("PERMISSION_GRANTS_INSTALLED", text)

    def test_ghostlock_permission_grants_report_the_direct_edit(self) -> None:
        cases = (
            (
                {"permission_grants_dump": True},
                "PERMISSION_GRANTS_DUMPED boot_id={boot_id} next=ready "
                "note=packages.xml copied",
            ),
            (
                {"permission_grants_restore": True},
                "PERMISSION_GRANTS_RESTORED boot_id={boot_id} next=ready "
                "note=packages.xml put back",
            ),
            (
                {},
                "PERMISSION_GRANTS_INSTALLED boot_id={boot_id} next=ready "
                "note=packages.xml replaced",
            ),
        )
        for extra, marker in cases:
            with self.subTest(marker=marker.split(" ")[0]):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = PortalProvisioner(
                        "192.0.2.1:5555",
                        1,
                        pathlib.Path(temporary),
                        permission_grants=True,
                        skip_build=True,
                        **extra,
                    )
                    target = next(
                        target
                        for target in TARGETS
                        if target.key == "portal-10-omni-3051355900018050"
                    )
                    boot_id = "11111111-1111-1111-1111-111111111111"
                    output = io.StringIO()
                    with (
                        mock.patch.object(provisioner, "connect"),
                        mock.patch.object(
                            provisioner, "verify_target", return_value=target
                        ),
                        mock.patch.object(
                            provisioner,
                            "adb_run",
                            return_value=subprocess.CompletedProcess(
                                [], 1, boot_id + "\n"
                            ),
                        ),
                        mock.patch.object(provisioner, "stage"),
                        mock.patch.object(
                            provisioner, "prepare_exploit_sentinel"
                        ),
                        mock.patch.object(
                            provisioner, "uninstall_exploit_sentinel"
                        ),
                        mock.patch.object(
                            provisioner, "kaslr_base", return_value=0x1000
                        ),
                        mock.patch.object(
                            provisioner, "memstart", return_value=0x2000
                        ),
                        mock.patch.object(
                            provisioner, "exploit", return_value=True
                        ) as exploit,
                        mock.patch.object(provisioner, "write_state"),
                        mock.patch.object(provisioner, "reboot"),
                        mock.patch.object(
                            provisioner,
                            "connect_after_reboot",
                            return_value=boot_id,
                        ),
                        mock.patch.object(
                            provisioner, "verify_across_two_reboots"
                        ) as verify,
                        mock.patch.dict(
                            os.environ, {"PORTAL_SKIP_CLEAN_BOOT": "1"}
                        ),
                        mock.patch("provision_portal.time.sleep"),
                        mock.patch.object(sys, "stdout", output),
                    ):
                        provisioner.target = target
                        provisioner.provision()

                exploit.assert_called_once()
                verify.assert_not_called()
                text = output.getvalue()
                self.assertIn(marker.format(boot_id=boot_id), text)
                self.assertNotIn("dry-run-boot", text)
                self.assertNotIn("packages.xml untouched", text)

    def test_a_ghostlock_grant_run_with_both_flags_reports_the_restore(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                permission_grants_dump=True,
                permission_grants_restore=True,
                skip_build=True,
            )
            target = next(
                target
                for target in TARGETS
                if target.key == "portal-10-omni-3051355900018050"
            )
            boot_id = "11111111-1111-1111-1111-111111111111"
            output = io.StringIO()
            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess(
                        [], 1, boot_id + "\n"
                    ),
                ),
                mock.patch.object(provisioner, "stage"),
                mock.patch.object(
                    provisioner, "prepare_exploit_sentinel"
                ),
                mock.patch.object(
                    provisioner, "uninstall_exploit_sentinel"
                ),
                mock.patch.object(
                    provisioner, "kaslr_base", return_value=0x1000
                ),
                mock.patch.object(
                    provisioner, "memstart", return_value=0x2000
                ),
                mock.patch.object(
                    provisioner, "exploit", return_value=True
                ) as exploit,
                mock.patch.object(provisioner, "write_state"),
                mock.patch.object(provisioner, "reboot"),
                mock.patch.object(
                    provisioner,
                    "connect_after_reboot",
                    return_value=boot_id,
                ),
                mock.patch.object(
                    provisioner, "verify_across_two_reboots"
                ) as verify,
                mock.patch.dict(
                    os.environ, {"PORTAL_SKIP_CLEAN_BOOT": "1"}
                ),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.target = target
                provisioner.provision()

            exploit.assert_called_once()
            verify.assert_not_called()
            text = output.getvalue()
            self.assertIn(
                "PERMISSION_GRANTS_RESTORED "
                f"boot_id={boot_id} next=ready "
                "note=packages.xml put back",
                text,
            )
            self.assertNotIn("PERMISSION_GRANTS_DUMPED", text)
            self.assertNotIn("PERMISSION_GRANTS_INSTALLED", text)

    def test_ota_prep_with_permission_grants_runner_carries_both(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                ota_prep=True,
            )
            provisioner.target = self.aloha_target()
            names, lines = provisioner.corepattern_runner_actions()
            self.assertEqual(names, ["permission_grants", "ota_prep"])
            apply_line = "/data/local/tmp/portal-packages apply"
            ota_flip_line = "/data/local/tmp/ota-flip"
            self.assertIn(apply_line, lines)
            self.assertIn(ota_flip_line, lines)
            self.assertIn("/data/local/tmp/ue-flip", lines)
            self.assertLess(lines.index(apply_line), lines.index(ota_flip_line))
            self.assertEqual(
                sum(
                    line.startswith(
                        "/system/bin/runcon u:r:shell:s0 "
                        "/system/bin/am broadcast"
                    )
                    for line in lines
                ),
                2,
            )

    def test_permission_grants_with_persistent_wireless_adb_carries_the_property(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
                permission_grants=True,
            )
            provisioner.target = self.aloha_target()
            provisioner.persist_wireless_adb = True
            names, lines = provisioner.corepattern_runner_actions()
            self.assertEqual(
                names, ["persistent_wireless_adb", "permission_grants"]
            )
            self.assertIn(
                "runcon u:r:init:s0 /system/bin/setprop "
                "persist.adb.tcp.port 5555",
                lines,
            )
            self.assertIn(
                "/data/local/tmp/portal-adb-boot property", lines
            )
            self.assertIn("/data/local/tmp/portal-packages apply", lines)

    def test_ota_prep_with_permission_grants_reports_both_actions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                ota_prep=True,
            )
            target = self.aloha_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            states: list[str] = []
            output = io.StringIO()
            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess(
                        [], 1, boot_id + "\n"
                    ),
                ),
                mock.patch.object(provisioner, "stage"),
                mock.patch("provision_portal.build"),
                mock.patch.object(
                    provisioner, "corepattern_exploit", return_value=True
                ),
                mock.patch.object(
                    provisioner,
                    "write_state",
                    side_effect=lambda status, *rest: states.append(status),
                ),
                mock.patch.object(provisioner, "reboot") as reboot,
                mock.patch.object(
                    provisioner, "connect_after_reboot"
                ) as connect_after_reboot,
                mock.patch.object(
                    provisioner, "verify_across_two_reboots"
                ) as verify,
                mock.patch.dict(
                    os.environ, {"PORTAL_SKIP_CLEAN_BOOT": "1"}
                ),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.target = target
                provisioner.provision()

        text = output.getvalue()
        self.assertIn("PERMISSION_GRANTS_INSTALLED", text)
        self.assertIn(
            f"OTA_PREP_INSTALLED boot_id={boot_id} flips=2 trigger=2 "
            "next=ready",
            text,
        )
        self.assertEqual(states, ["pending", "complete"])
        reboot.assert_not_called()
        connect_after_reboot.assert_not_called()
        verify.assert_not_called()

    def test_permission_grants_with_another_action_still_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                kiosk_permissions=True,
            )
            target = self.aloha_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            output = io.StringIO()
            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess(
                        [], 1, boot_id + "\n"
                    ),
                ),
                mock.patch.object(provisioner, "stage"),
                mock.patch("provision_portal.build"),
                mock.patch.object(
                    provisioner, "apply_kiosk_permissions"
                ),
                mock.patch.object(
                    provisioner, "corepattern_exploit", return_value=True
                ),
                mock.patch.object(provisioner, "write_state"),
                mock.patch.object(provisioner, "reboot"),
                mock.patch.object(
                    provisioner,
                    "connect_after_reboot",
                    return_value=boot_id,
                ),
                mock.patch.object(
                    provisioner, "verify_across_two_reboots"
                ) as verify,
                mock.patch.dict(
                    os.environ, {"PORTAL_SKIP_CLEAN_BOOT": "1"}
                ),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.target = target
                provisioner.provision()

        verify.assert_called_once_with(first_boot=boot_id)
        self.assertIn("PERMISSION_GRANTS_INSTALLED", output.getvalue())

    def test_the_grant_pass_only_skips_verification_for_its_own_actions(
        self,
    ) -> None:
        cases = (
            ({"permission_grants": True}, False),
            (
                {"permission_grants": True, "persistent_wireless_adb": True},
                True,
            ),
            (
                {
                    "permission_grants": True,
                    "disable_adb_auth_timeout": True,
                },
                True,
            ),
            ({"permission_grants": True, "ota_prep": True}, False),
            ({"permission_grants": True, "kiosk_permissions": True}, True),
            ({"permission_grants": True, "kiosk_home": True}, True),
            (
                {"permission_grants": True, "system_theme_control": "dark"},
                True,
            ),
        )
        for options, expected in cases:
            with self.subTest(options=options):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = PortalProvisioner(
                        "192.0.2.1:5555",
                        1,
                        pathlib.Path(temporary),
                        **options,
                    )
                    self.assertEqual(
                        provisioner.grant_run_needs_reboot_verification(),
                        expected,
                    )
        with tempfile.TemporaryDirectory() as temporary:
            configured = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                persistent_wireless_adb=True,
            )
            configured.adb_framework_boot_configured = True
            self.assertFalse(configured.grant_run_needs_reboot_verification())

    def test_a_grant_run_that_installs_the_wireless_property_still_verifies(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555",
                1,
                pathlib.Path(temporary),
                permission_grants=True,
                persistent_wireless_adb=True,
            )
            provisioner.persist_wireless_adb = True
            provisioner.adb_framework_boot_configured = True
            self.assertTrue(provisioner.grant_run_needs_reboot_verification())


class ScreenChecklistCliTest(unittest.TestCase):
    PACKAGE = "dev.portal.setupscreen"
    START = f"am start -n {PACKAGE}/.SetupActivity"
    BOOT_BEFORE = "11111111-1111-1111-1111-111111111111"
    BOOT_AFTER = "22222222-2222-2222-2222-222222222222"

    @staticmethod
    def corepattern_target():
        return next(
            target
            for target in TARGETS
            if target.key == "portal-plus-aloha-1041552900018050"
        )

    @staticmethod
    def address_discovery_target():
        return next(
            target
            for target in TARGETS
            if target.key == "portal-10-omni-3051355900018050"
        )

    def started(
        self, directory: pathlib.Path, **options: object
    ) -> PortalProvisioner:
        return PortalProvisioner(
            "818PGA02P1200D15",
            1,
            directory,
            screen_package=self.PACKAGE,
            **options,
        )

    def commands(self, adb_run) -> list[list[str]]:
        return [entry.args[0] for entry in adb_run.call_args_list]

    def countdown_command(
        self, remaining: int, reason: str = "", token: str = "token"
    ) -> list[str]:
        command = (
            f"{self.START} --es countdown 'Rebooting in {remaining}...' "
            f"--es countdowntoken '{token}'"
        )
        if reason:
            command = f"{command} --es countdownreason '{reason}'"
        return ["shell", command]

    def countdown_commands(
        self, seconds: int, reason: str = "", token: str = "token"
    ) -> list[list[str]]:
        expected: list[list[str]] = []
        for remaining in range(seconds, 0, -1):
            expected.append(self.countdown_command(remaining, reason, token))
            expected.append(["shell", "logcat", "-d", "-s", "PortalSetupScreen:I"])
        return expected

    def needs_wifi_dialog_body(self) -> str:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        body = re.search(
            r"function Show-PortalNeedsWifi \{(.*?)\n\}",
            tools.read_text(encoding="utf-8"),
            re.S,
        )
        if not body:
            self.fail("the helper has no needs-wifi dialog function")
        return body.group(1)

    def screen_harness(self, body: str) -> str:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        root = str(tools.parent).replace("'", "''")
        return (
            "$ErrorActionPreference = 'Stop'\n"
            f"$ToolRoot = '{root}'\n"
            ". (Join-Path $ToolRoot 'OpenPortalTools.ps1')\n"
            + body
        )

    def ota_watch_script(self, server_lines: list[str]) -> str:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        text = path.read_text(encoding="utf-8")
        watcher = re.search(
            r"function Watch-OtaProgress \{(.*?)^\}", text, re.S | re.M
        )
        if not watcher:
            self.fail("the revert script has no progress watch function")
        patterns = re.search(
            r"\$script:OtaReadyPatterns = @\((.*?)\n\)", text, re.S
        )
        if not patterns:
            self.fail("the revert script has no ready patterns")
        lines = "\n".join(f"    '{line}'" for line in server_lines)
        harness = """
$script:ServerOutLog = 'server-out.log'
$script:ServerErrLog = 'server-err.log'
$script:ServerOutOffset = 0
$script:ServerErrOffset = 0
$script:AdbHintNextRun = 'Then run the revert script again.'
$script:OtaReadyPatterns = @(__PATTERNS__
)
$script:Progress = New-Object System.Collections.Generic.List[string]
$script:Steps = New-Object System.Collections.Generic.List[string]
$script:ServerLines = @(
__LINES__
)
$script:Reads = 0
function Read-NewLogLines {
    param([string]$Path, [ref]$Offset)
    if ($Path -eq $script:ServerOutLog -and $script:Reads -eq 0) {
        $script:Reads = 1
        return $script:ServerLines
    }
    return @()
}
function Get-PortalBootId { param([int]$TimeoutSeconds = 30) return '11111111-2222-3333-4444-555555555555' }
function Set-OtaScreenProgress { param([string]$Text) $script:Progress.Add($Text) }
function Set-SetupScreenStep { param([int]$Phase, [string]$Key, [string]$State) $script:Steps.Add("$Phase/$Key=$State") }
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    if (($AdbArgs -join ' ') -match 'get-state') { return [pscustomobject]@{ Output = 'device'; Code = 0 } }
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
function Start-Sleep { param([int]$Seconds) }
function Wait-PortalRestart { param([string]$PreviousBootId, [int]$TimeoutSeconds = 300) return 'back' }
function Show-SetupScreen { }
function Watch-OtaProgress {__WATCHER__
}
$result = Watch-OtaProgress -FirmwareBytes 1000 -TimeoutSeconds 0
'READY: ' + $result.Ready
foreach ($text in $script:Progress) { 'PROGRESS: ' + $text }
foreach ($step in $script:Steps) { 'STEP: ' + $step }
"""
        return self.screen_harness(
            harness.replace("__PATTERNS__", patterns.group(1))
            .replace("__LINES__", lines)
            .replace("__WATCHER__", watcher.group(1))
        )

    def phase5_script(
        self,
        *,
        do_install: bool,
        remove_old: bool | None = None,
        parts: int = 1,
        client: str = "known",
        installed: str = "other",
        install_kinds: tuple[str, ...] = ("ok",),
    ) -> str:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        bodies = {}
        for name in (
            "Get-SignatureHashCode",
            "Get-InstalledMessengerHash",
            "Invoke-Phase5",
        ):
            found = re.search(
                r"function " + name + r" \{(.*?)^\}", text, re.S | re.M
            )
            if not found:
                self.fail(f"the launcher has no {name}")
            bodies[name] = found.group(1)
        cert = re.search(r'\$script:MessengerCertHex = "([0-9a-fA-F]+)"', text)
        if not cert:
            self.fail("the launcher has no Messenger certificate")

        answers = [do_install]
        if remove_old is not None:
            answers.append(remove_old)
        answer_list = ", ".join(
            "$true" if value else "$false" for value in answers
        )
        kind_list = ", ".join(f"'{kind}'" for kind in install_kinds)
        part_list = ", ".join(
            f"'C:\\fake\\part{number}.apk'" for number in range(1, parts + 1)
        )
        client_hex = "$script:CertHex" if client == "known" else "'deadbeef'"
        if installed == "known":
            installed_hash = "$script:KnownHash"
        elif installed == "other":
            installed_hash = "Get-SignatureHashCode 'deadbeef'"
        else:
            installed_hash = "''"
        installed_flag = "$false" if installed == "absent" else "$true"

        harness = r"""
$script:Log = New-Object System.Collections.Generic.List[string]
$script:Commands = New-Object System.Collections.Generic.List[string]
$script:Answers = New-Object System.Collections.Queue
foreach ($answer in @(__ANSWERS__)) { $script:Answers.Enqueue($answer) }
$script:InstallQueue = New-Object System.Collections.Queue
foreach ($kind in @(__INSTALL_KINDS__)) { $script:InstallQueue.Enqueue($kind) }
$script:Installed = __INSTALLED_BOOL__
$script:ClientHex = __CLIENT__
$script:Base = 'C:\fake\base.apk'
$script:Parts = @(__PARTS__)

function Write-Phase { param([string]$m) $script:Log.Add("PHASE: $m") }
function Write-Ok { param([string]$m) $script:Log.Add("OK: $m") }
function Write-Notice { param([string]$m) $script:Log.Add("NOTICE: $m") }
function Write-AdbRecoveryHint { }
function Resolve-Serial { }
function Wait-PortalReady { param([int]$TimeoutSeconds = 120) return $true }
function Set-SetupScreenStep { param([int]$Phase, [string]$Key, [string]$State) $script:Log.Add("STEP: $Phase/$Key=$State") }
function Set-PresenceMessengerTrust { param([string]$ClientCertHex) $script:Log.Add("PATCH: $ClientCertHex") }
function Ask-PortalGsfIdCopy { param([switch]$ScreenRemoved) $script:Log.Add("GSFCOPY") }
function Show-PortalGsfIdByHand { $script:Log.Add("GSFBYHAND") }
function Disable-AppVerifier { }
function Get-MessengerApk { return [pscustomobject]@{ Base = $script:Base; Parts = $script:Parts } }
function Get-ApkSignerCert { param([string]$Apk, [int]$Sdk) return [pscustomobject]@{ Hex = $script:ClientHex; Sha256 = '0011223344556677' } }
function Test-PackageInstalled { param([string]$Package) return $script:Installed }
function Invoke-Adb {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $script:Commands.Add('ADB: ' + ($AdbArgs -join ' '))
    return ''
}
function Read-YesNo {
    param([Parameter(Mandatory)][string]$Prompt, [Parameter(Mandatory)][string]$Invalid)
    if ($script:Answers.Count -eq 0) { throw "unexpected question: $Prompt" }
    $script:Log.Add('ASK: ' + $Prompt)
    return $script:Answers.Dequeue()
}
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $joined = $AdbArgs -join ' '
    $script:Commands.Add('Q: ' + $joined)
    if ($joined -match 'presence') {
        return [pscustomobject]@{ Output = "past signatures:[$($script:KnownHash)]"; Code = 0 }
    }
    if ($joined -match 'ro\.build\.version\.sdk') {
        return [pscustomobject]@{ Output = '29'; Code = 0 }
    }
    if ($joined -match 'dumpsys package com\.facebook\.orca') {
        if ($script:InstalledHash) {
            return [pscustomobject]@{ Output = "signatures:[$($script:InstalledHash)] versionName=1.0"; Code = 0 }
        }
        return [pscustomobject]@{ Output = 'versionName=1.0'; Code = 0 }
    }
    if ($joined -match '^install') {
        $kind = if ($script:InstallQueue.Count -gt 0) { $script:InstallQueue.Dequeue() } else { 'ok' }
        if ($kind -eq 'fail-sig') {
            return [pscustomobject]@{ Output = 'adb: failed to install: Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: Package com.facebook.orca signatures do not match previously installed version; ignoring!]'; Code = 1 }
        }
        if ($kind -eq 'fail-other') {
            return [pscustomobject]@{ Output = 'adb: failed to install: Failure [INSTALL_FAILED_INSUFFICIENT_STORAGE]'; Code = 1 }
        }
        return [pscustomobject]@{ Output = 'Success'; Code = 0 }
    }
    return [pscustomobject]@{ Output = ''; Code = 0 }
}

function Get-SignatureHashCode {__SIGHASH__
}
function Get-InstalledMessengerHash {__INSTHASH__
}
$script:CertHex = '__CERTHEX__'
$script:MessengerCertHex = $script:CertHex
$script:KnownHash = Get-SignatureHashCode $script:CertHex
$script:InstalledHash = __INSTALLED_HASH__
function Invoke-Phase5 {__PHASE5__
}

try {
    Invoke-Phase5
    'RESULT: ok'
} catch {
    'RESULT: threw ' + $_.Exception.Message
}
foreach ($entry in $script:Log) { 'LOG: ' + $entry }
foreach ($command in $script:Commands) { 'CMD: ' + $command }
"""
        return self.screen_harness(
            harness.replace("__ANSWERS__", answer_list)
            .replace("__INSTALL_KINDS__", kind_list)
            .replace("__INSTALLED_BOOL__", installed_flag)
            .replace("__CLIENT__", client_hex)
            .replace("__PARTS__", part_list)
            .replace("__SIGHASH__", bodies["Get-SignatureHashCode"])
            .replace("__INSTHASH__", bodies["Get-InstalledMessengerHash"])
            .replace("__PHASE5__", bodies["Invoke-Phase5"])
            .replace("__CERTHEX__", cert.group(1))
            .replace("__INSTALLED_HASH__", installed_hash)
        )

    def run_phase5(self, **options: object) -> tuple[str, list[str], list[str]]:
        result = self.run_screen_powershell(self.phase5_script(**options))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = result.stdout.splitlines()
        outcome = next(
            (line[len("RESULT: ") :] for line in lines if line.startswith("RESULT: ")),
            None,
        )
        if outcome is None:
            self.fail("the phase 5 harness printed no result")
        log = [line[len("LOG: ") :] for line in lines if line.startswith("LOG: ")]
        commands = [
            line[len("CMD: ") :] for line in lines if line.startswith("CMD: ")
        ]
        return outcome, log, commands

    def run_screen_powershell(
        self, script: str
    ) -> subprocess.CompletedProcess[str]:
        command = None
        for name in ("powershell", "pwsh"):
            found = shutil.which(name)
            if found:
                command = [found, "-NoProfile"]
                if os.name == "nt":
                    command += ["-ExecutionPolicy", "Bypass"]
                break
        if command is None:
            self.skipTest("PowerShell is not available")
        with tempfile.TemporaryDirectory() as temporary:
            harness = pathlib.Path(temporary) / "harness.ps1"
            harness.write_text(script, encoding="utf-8")
            return subprocess.run(
                command + ["-File", str(harness)],
                capture_output=True,
                text=True,
                timeout=120,
            )

    def state_payload(
        self, result: subprocess.CompletedProcess[str]
    ) -> dict:
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        command = re.search(r"^COMMAND: (.*)$", result.stdout, re.M)
        if not command:
            self.fail("the harness sent no state command")
        payload = re.search(r"--es state '(.*)'$", command.group(1).strip())
        if not payload:
            self.fail("the state command carries no payload")
        return json.loads(payload.group(1).replace('\\"', '"'))

    def test_flag_parses_and_asks_for_no_device_action(self) -> None:
        with mock.patch.object(
            sys,
            "argv",
            ["provision_portal.py", "--screen-package", self.PACKAGE],
        ):
            arguments = parse_args()

        self.assertEqual(arguments.screen_package, self.PACKAGE)
        self.assertFalse(arguments.screen_steps)

        with mock.patch.object(
            sys,
            "argv",
            [
                "provision_portal.py",
                "--screen-package",
                self.PACKAGE,
                "--screen-steps",
            ],
        ):
            arguments = parse_args()

        self.assertTrue(arguments.screen_steps)

        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(pathlib.Path(temporary))
            self.assertEqual(provisioner.requested_actions(), {})
            self.assertFalse(provisioner.privileged_requested())

    def test_the_steps_flag_needs_the_screen_package(self) -> None:
        with mock.patch.object(
            sys, "argv", ["provision_portal.py", "--screen-steps"]
        ):
            with self.assertRaises(SystemExit):
                parse_args()

    def test_every_restart_counts_down_on_the_screen_first(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(pathlib.Path(temporary))
            with (
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ) as adb_run,
                mock.patch.object(
                    provisioner, "screen_token", return_value="token"
                ),
                mock.patch("provision_portal.time.sleep") as sleep,
            ):
                provisioner.reboot_device()

            expected = self.countdown_commands(10) + [
                ["shell", "cat", "/proc/sys/kernel/random/boot_id"],
                ["reboot"],
                ["get-state"],
            ]
            self.assertEqual(self.commands(adb_run), expected)
            self.assertEqual(
                [entry.args[0] for entry in sleep.call_args_list], [1] * 10
            )

    def test_the_countdown_carries_its_reason_and_the_given_seconds(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(pathlib.Path(temporary))
            with (
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ) as adb_run,
                mock.patch.object(
                    provisioner, "screen_token", return_value="token"
                ),
                mock.patch("provision_portal.time.sleep") as sleep,
            ):
                provisioner.reboot_device(reason="Loading the exploit", seconds=4)

            expected = self.countdown_commands(
                4, reason="Loading the exploit"
            ) + [
                ["shell", "cat", "/proc/sys/kernel/random/boot_id"],
                ["reboot"],
                ["get-state"],
            ]
            self.assertEqual(self.commands(adb_run), expected)
            self.assertEqual(
                [entry.args[0] for entry in sleep.call_args_list], [1, 1, 1, 1]
            )

    def test_a_reboot_now_press_ends_the_countdown_at_once(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(pathlib.Path(temporary))
            reads = {"count": 0}

            def adb_run(arguments, timeout=None, check=False):
                if arguments[:3] == [
                    "shell",
                    "logcat",
                    "-d",
                ]:
                    reads["count"] += 1
                    # The screen asked on the second count, so only two are sent.
                    if reads["count"] >= 2:
                        return subprocess.CompletedProcess(
                            arguments, 0, "REBOOT_NOW token=token\n"
                        )
                    return subprocess.CompletedProcess(arguments, 0, "")
                return subprocess.CompletedProcess(arguments, 0, "")

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run) as adb,
                mock.patch.object(
                    provisioner, "screen_token", return_value="token"
                ),
                mock.patch("provision_portal.time.sleep"),
            ):
                provisioner.reboot_device()

            countdowns = [
                command
                for command in self.commands(adb)
                if "countdown" in " ".join(command)
            ]
            self.assertEqual(len(countdowns), 2)
            self.assertEqual(
                countdowns[0],
                [
                    "shell",
                    f"{self.START} --es countdown 'Rebooting in 10...' "
                    "--es countdowntoken 'token'",
                ],
            )
            self.assertEqual(
                countdowns[1],
                [
                    "shell",
                    f"{self.START} --es countdown 'Rebooting in 9...' "
                    "--es countdowntoken 'token'",
                ],
            )
            self.assertEqual(self.commands(adb).count(["reboot"]), 1)

    def test_without_the_flag_only_the_restart_is_sent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "818PGA02P1200D15", 1, pathlib.Path(temporary)
            )
            with (
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ) as adb_run,
                mock.patch("provision_portal.time.sleep") as sleep,
            ):
                provisioner.screen_step("Starting from a clean boot", "active")
                provisioner.screen_show()
                provisioner.screen_finish_steps()
                provisioner.reboot_device()

            self.assertEqual(
                self.commands(adb_run),
                [
                    ["shell", "cat", "/proc/sys/kernel/random/boot_id"],
                    ["reboot"],
                    ["get-state"],
                ],
            )
            sleep.assert_not_called()

    def test_a_restart_that_lands_is_not_sent_again(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(pathlib.Path(temporary))
            boot_id = [self.BOOT_BEFORE]

            def adb_run(arguments, timeout=None, check=False):
                if arguments == ["reboot"]:
                    boot_id[0] = self.BOOT_AFTER
                    return subprocess.CompletedProcess(arguments, 0, "")
                if arguments == ["get-state"]:
                    return subprocess.CompletedProcess(arguments, 0, "device\n")
                return subprocess.CompletedProcess(
                    arguments, 0, boot_id[0] + "\n"
                )

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run) as adb,
                mock.patch("provision_portal.time.sleep"),
            ):
                provisioner.reboot_device()

            commands = self.commands(adb)
            self.assertEqual(commands.count(["reboot"]), 1)
            self.assertEqual(
                commands[-3:],
                [
                    ["reboot"],
                    ["get-state"],
                    ["shell", "cat", "/proc/sys/kernel/random/boot_id"],
                ],
            )

    def test_a_restart_the_portal_missed_is_sent_again(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(pathlib.Path(temporary))
            restarts = 0

            def adb_run(arguments, timeout=None, check=False):
                nonlocal restarts
                if arguments == ["reboot"]:
                    restarts += 1
                    return subprocess.CompletedProcess(arguments, 0, "")
                if arguments == ["get-state"]:
                    if restarts >= 2:
                        return subprocess.CompletedProcess(
                            arguments, 1, "error: device not found\n"
                        )
                    return subprocess.CompletedProcess(arguments, 0, "device\n")
                return subprocess.CompletedProcess(
                    arguments, 0, self.BOOT_BEFORE + "\n"
                )

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch("provision_portal.time.sleep"),
            ):
                provisioner.reboot_device(down_wait_seconds=0)

            self.assertEqual(restarts, 2)

    def test_a_restart_that_never_reached_the_portal_is_sent_again(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(pathlib.Path(temporary))
            restarts = 0
            link_down = False
            boot_id = [self.BOOT_BEFORE]

            def adb_run(arguments, timeout=None, check=False):
                nonlocal restarts, link_down
                if arguments == ["reboot"]:
                    restarts += 1
                    if restarts == 1:
                        link_down = True
                        return subprocess.CompletedProcess(
                            arguments, 1, "error: device not found\n"
                        )
                    boot_id[0] = self.BOOT_AFTER
                    return subprocess.CompletedProcess(arguments, 0, "")
                if arguments == ["get-state"]:
                    if link_down:
                        link_down = False
                        return subprocess.CompletedProcess(
                            arguments, 1, "error: device not found\n"
                        )
                    return subprocess.CompletedProcess(arguments, 0, "device\n")
                return subprocess.CompletedProcess(arguments, 0, boot_id[0] + "\n")

            output = io.StringIO()
            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run) as adb,
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", output),
            ):
                provisioner.reboot_device()

            self.assertEqual(self.commands(adb).count(["reboot"]), 2)
            self.assertIn("REBOOT_RETRY attempt=1", output.getvalue())

    def test_a_restart_that_lands_without_an_acknowledgement_is_not_sent_again(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(pathlib.Path(temporary))
            link_down = False
            boot_id = [self.BOOT_BEFORE]

            def adb_run(arguments, timeout=None, check=False):
                nonlocal link_down
                if arguments == ["reboot"]:
                    link_down = True
                    boot_id[0] = self.BOOT_AFTER
                    return subprocess.CompletedProcess(
                        arguments, 1, "error: closed\n"
                    )
                if arguments == ["get-state"]:
                    if link_down:
                        link_down = False
                        return subprocess.CompletedProcess(
                            arguments, 1, "error: device not found\n"
                        )
                    return subprocess.CompletedProcess(arguments, 0, "device\n")
                return subprocess.CompletedProcess(arguments, 0, boot_id[0] + "\n")

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run) as adb,
                mock.patch("provision_portal.time.sleep"),
            ):
                provisioner.reboot_device()

            self.assertEqual(self.commands(adb).count(["reboot"]), 1)

    def test_a_lost_tcp_link_is_reconnected_before_the_restart_is_sent_again(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = PortalProvisioner(
                "192.0.2.1:5555", 1, pathlib.Path(temporary)
            )
            restarts = 0
            link_down = False
            boot_id = [self.BOOT_BEFORE]

            def fake_run(arguments, timeout=None, check=False):
                nonlocal restarts, link_down
                if arguments == ["adb", "connect", "192.0.2.1:5555"]:
                    link_down = False
                    return subprocess.CompletedProcess(arguments, 0, "")
                command = arguments[3:]
                if command == ["reboot"]:
                    restarts += 1
                    if restarts == 1:
                        link_down = True
                        return subprocess.CompletedProcess(
                            arguments, 1, "error: device not found\n"
                        )
                    boot_id[0] = self.BOOT_AFTER
                    return subprocess.CompletedProcess(arguments, 0, "")
                if command == ["get-state"]:
                    if link_down:
                        return subprocess.CompletedProcess(
                            arguments, 1, "error: device not found\n"
                        )
                    return subprocess.CompletedProcess(arguments, 0, "device\n")
                return subprocess.CompletedProcess(arguments, 0, boot_id[0] + "\n")

            with (
                mock.patch.object(provisioner, "run", side_effect=fake_run) as run,
                mock.patch("provision_portal.time.sleep"),
            ):
                provisioner.reboot_device()

            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(
                len(
                    [
                        command
                        for command in commands
                        if command[3:] == ["reboot"]
                    ]
                ),
                2,
            )
            self.assertIn(["adb", "connect", "192.0.2.1:5555"], commands)

    def test_a_portal_that_never_goes_down_ends_with_the_power_button_error(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(pathlib.Path(temporary))

            def adb_run(arguments, timeout=None, check=False):
                if arguments == ["get-state"]:
                    return subprocess.CompletedProcess(arguments, 0, "device\n")
                return subprocess.CompletedProcess(
                    arguments, 0, self.BOOT_BEFORE + "\n"
                )

            with (
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run) as adb,
                mock.patch("provision_portal.time.sleep"),
            ):
                with self.assertRaises(ProvisionError) as raised:
                    provisioner.reboot_device(down_wait_seconds=0)

            self.assertEqual(self.commands(adb).count(["reboot"]), 3)
            self.assertIn("did not restart", str(raised.exception))
            self.assertIn("power button", str(raised.exception))

    def test_the_steps_are_ticked_by_their_exact_names(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(
                pathlib.Path(temporary), screen_steps=True
            )
            with mock.patch.object(
                provisioner,
                "adb_run",
                return_value=subprocess.CompletedProcess([], 0, ""),
            ) as adb_run:
                provisioner.screen_step(
                    "Restarting to check the changes stick", "active"
                )

            self.assertEqual(
                self.commands(adb_run),
                [
                    [
                        "shell",
                        f"{self.START} --es substep "
                        "'Restarting to check the changes stick' "
                        "--es substate 'active'",
                    ]
                ],
            )

    def test_a_successful_attempt_ticks_the_setup_steps_and_the_cleanup_reboot(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(
                pathlib.Path(temporary),
                permission_grants=True,
                screen_steps=True,
            )
            provisioner.target = self.corepattern_target()

            def adb_run(arguments, timeout=None, check=False):
                return subprocess.CompletedProcess(
                    arguments, 0, self.BOOT_BEFORE + "\n"
                )

            with (
                mock.patch.object(provisioner, "prepare_corepattern_files"),
                mock.patch.object(provisioner, "install_corepattern_runner"),
                mock.patch.object(provisioner, "start_corepattern_exploit"),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run) as adb,
                mock.patch.object(
                    provisioner,
                    "wait_corepattern_helper",
                    return_value=(True, "ok"),
                ),
                mock.patch.object(
                    provisioner, "screen_token", return_value="token"
                ),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                self.assertTrue(provisioner.corepattern_exploit(1))

            self.assertEqual(
                self.commands(adb),
                [
                    ["shell", "cat", "/proc/sys/kernel/random/boot_id"],
                    [
                        "shell",
                        f"{self.START} --es substep "
                        "'Setting up the wireless recovery channel' "
                        "--es substate 'done'",
                    ],
                    [
                        "shell",
                        f"{self.START} --es substep "
                        "'Keeping ADB alive across restarts' "
                        "--es substate 'done'",
                    ],
                    [
                        "shell",
                        f"{self.START} --es substep "
                        "'Restarting to apply the changes' "
                        "--es substate 'active'",
                    ],
                    *self.countdown_commands(10),
                    ["shell", "cat", "/proc/sys/kernel/random/boot_id"],
                    ["reboot"],
                    ["get-state"],
                ],
            )

    def test_the_phase_1_run_ticks_the_five_steps_in_order(self) -> None:
        boot_before = "11111111-1111-1111-1111-111111111111"
        boot_after = "22222222-2222-2222-2222-222222222222"
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
                screen_steps=True,
            )
            target = self.corepattern_target()
            boot_ids = [boot_before, boot_after, boot_after]
            output = io.StringIO()

            def adb_run(arguments, timeout=None, check=False):
                if arguments[:3] == [
                    "shell",
                    "cat",
                    "/proc/sys/kernel/random/boot_id",
                ]:
                    return subprocess.CompletedProcess(
                        arguments, 0, boot_ids.pop(0) + "\n"
                    )
                if arguments[1:3] == ["test", "-f"]:
                    return subprocess.CompletedProcess(arguments, 1, "")
                return subprocess.CompletedProcess(arguments, 0, "")

            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run) as adb,
                mock.patch.object(provisioner, "stage"),
                mock.patch("provision_portal.build"),
                mock.patch.object(provisioner, "install_corepattern_runner"),
                mock.patch.object(
                    provisioner,
                    "wait_corepattern_helper",
                    return_value=(True, "ok"),
                ),
                mock.patch.object(
                    provisioner, "install_uid1000_runtime_payload"
                ),
                mock.patch.object(provisioner, "prepare_camera_light_install"),
                mock.patch.object(
                    provisioner, "disable_adb_authorization_timeout"
                ),
                mock.patch.object(provisioner, "verify_requested_state"),
                mock.patch.object(provisioner, "write_state"),
                mock.patch.object(provisioner, "reboot_device"),
                mock.patch.object(
                    provisioner,
                    "connect_after_reboot",
                    return_value=boot_after,
                ),
                mock.patch.object(provisioner, "push_text_atomic"),
                mock.patch.dict(os.environ),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", output),
            ):
                os.environ.pop("PORTAL_SKIP_CLEAN_BOOT", None)
                provisioner.target = target
                provisioner.provision()

            names = [
                re.search(
                    r"--es substep '([^']+)'", " ".join(command)
                ).group(1)
                for command in self.commands(adb)
                if "substep" in " ".join(command)
            ]
            self.assertEqual(list(dict.fromkeys(names)), list(SCREEN_STEPS))

    def test_a_refused_adb_boot_hook_never_records_the_persistence(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(
                pathlib.Path(temporary), persistent_wireless_adb=True
            )
            target = self.corepattern_target()
            helper_log = (
                "portal-adb-boot: property ok=1 value=5555 action=append\n"
                "portal-adb-boot: hook ok=0 reason=size\n"
                "PORTAL_HELPER_END rc=0\n"
            )
            output = io.StringIO()

            def adb_run(arguments, timeout=None, check=False):
                if arguments[1:3] == ["test", "-f"]:
                    return subprocess.CompletedProcess(arguments, 1, "")
                return subprocess.CompletedProcess(
                    arguments, 0, self.BOOT_BEFORE + "\n"
                )

            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(provisioner, "stage"),
                mock.patch("provision_portal.build"),
                mock.patch.object(provisioner, "install_corepattern_runner"),
                mock.patch.object(
                    provisioner,
                    "wait_corepattern_helper",
                    side_effect=lambda attempt, boot_id: (
                        provisioner.corepattern_helper_outcome(
                            helper_log, None
                        )
                    ),
                ),
                mock.patch.object(
                    provisioner, "install_uid1000_runtime_payload"
                ),
                mock.patch.object(provisioner, "prepare_camera_light_install"),
                mock.patch.object(
                    provisioner, "disable_adb_authorization_timeout"
                ),
                mock.patch.object(provisioner, "verify_requested_state"),
                mock.patch.object(provisioner, "write_state"),
                mock.patch.object(provisioner, "reboot_device"),
                mock.patch.object(
                    provisioner,
                    "connect_after_reboot",
                    return_value=self.BOOT_AFTER,
                ),
                mock.patch.object(provisioner, "push_text_atomic") as push,
                mock.patch.object(
                    provisioner, "verify_across_two_reboots"
                ) as verify,
                mock.patch.dict(os.environ),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", output),
            ):
                os.environ.pop("PORTAL_SKIP_CLEAN_BOOT", None)
                provisioner.target = target
                with self.assertRaises(ProvisionError):
                    provisioner.provision()

            verify.assert_not_called()
            self.assertNotIn(
                ADB_FRAMEWORK_BOOT_INSTALLED_REMOTE,
                [call.args[1] for call in push.call_args_list],
            )
            self.assertIn(
                "COREPATTERN_RESULT attempt=1 success=0 "
                "reason=the helper refused the ADB boot hook: reason=size",
                output.getvalue(),
            )
            self.assertNotIn("ADB_FRAMEWORK_BOOT_OK", output.getvalue())

    def test_a_failed_attempt_ticks_no_step_and_still_counts_down(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(
                pathlib.Path(temporary),
                permission_grants=True,
                screen_steps=True,
            )
            provisioner.target = self.corepattern_target()

            def adb_run(arguments, timeout=None, check=False):
                return subprocess.CompletedProcess(
                    arguments, 0, self.BOOT_BEFORE + "\n"
                )

            with (
                mock.patch.object(provisioner, "prepare_corepattern_files"),
                mock.patch.object(provisioner, "install_corepattern_runner"),
                mock.patch.object(provisioner, "start_corepattern_exploit"),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run) as adb,
                mock.patch.object(
                    provisioner,
                    "wait_corepattern_helper",
                    return_value=(False, "timeout"),
                ),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                self.assertFalse(provisioner.corepattern_exploit(1))

            commands = self.commands(adb)
            self.assertFalse(
                [command for command in commands if "substep" in " ".join(command)],
                commands,
            )
            self.assertEqual(commands[-1], ["get-state"])
            self.assertEqual(commands[-2], ["reboot"])
            self.assertEqual(
                len(
                    [
                        command
                        for command in commands
                        if "countdown" in " ".join(command)
                    ]
                ),
                10,
            )

    def test_a_run_that_owns_no_step_still_announces_its_restarts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(
                pathlib.Path(temporary), permission_grants=True
            )
            provisioner.target = self.corepattern_target()

            def adb_run(arguments, timeout=None, check=False):
                return subprocess.CompletedProcess(
                    arguments, 0, self.BOOT_BEFORE + "\n"
                )

            with (
                mock.patch.object(provisioner, "prepare_corepattern_files"),
                mock.patch.object(provisioner, "install_corepattern_runner"),
                mock.patch.object(provisioner, "start_corepattern_exploit"),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run) as adb,
                mock.patch.object(
                    provisioner,
                    "wait_corepattern_helper",
                    return_value=(True, "ok"),
                ),
                mock.patch.object(
                    provisioner, "screen_token", return_value="token"
                ),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                self.assertTrue(provisioner.corepattern_exploit(1))

            commands = self.commands(adb)
            self.assertFalse(
                [
                    command
                    for command in commands
                    if "substep" in " ".join(command)
                ],
                commands,
            )
            self.assertEqual(
                [
                    command
                    for command in commands
                    if "countdown" in " ".join(command)
                ],
                [
                    self.countdown_command(
                        remaining, reason="Applying the changes"
                    )
                    for remaining in range(10, 0, -1)
                ],
            )
            self.assertEqual(commands.count(["reboot"]), 1)

    def test_the_ghostlock_cleanup_restart_carries_its_reason(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(
                pathlib.Path(temporary), debloat=True, block_remote_wipe=True
            )
            provisioner.target = next(
                target
                for target in TARGETS
                if target.key == "portal-go-terry-5051355900018050"
            )
            real_popen = subprocess.Popen
            script = (
                "import sys\n"
                "sys.stdout.write('provision actions complete ok=1\\n')\n"
                "sys.stdout.flush()\n"
            )
            action_processes: list[subprocess.Popen[bytes]] = []

            def action_process(
                *args: object, **kwargs: object
            ) -> subprocess.Popen[bytes]:
                process = real_popen(
                    [sys.executable, "-c", script],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    bufsize=0,
                )
                action_processes.append(process)
                return process

            with (
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ) as adb,
                mock.patch.object(
                    provisioner, "screen_token", return_value="token"
                ),
                mock.patch(
                    "provision_portal.subprocess.Popen",
                    side_effect=action_process,
                ),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                self.assertTrue(provisioner.exploit(0x1000, 0x2000, 1))
            for process in action_processes:
                assert process.stdout is not None
                process.stdout.close()

            commands = self.commands(adb)
            countdowns = [
                command
                for command in commands
                if "countdown" in " ".join(command)
            ]
            self.assertEqual(
                countdowns,
                [
                    self.countdown_command(
                        remaining, reason="Applying the changes"
                    )
                    for remaining in range(10, 0, -1)
                ],
            )
            self.assertEqual(commands.count(["reboot"]), 1)

    def test_every_nested_run_inherits_the_screen_package(self) -> None:
        source = (ROOT / "tools/provision_portal.py").read_text(
            encoding="utf-8"
        )
        start = source.index("    def provision(self) -> None:")
        body = source[start:source.index("\n\ndef ", start)]
        nested = body.count("PortalProvisioner(")
        self.assertGreater(nested, 0)
        self.assertEqual(
            body.count("screen_package=self.screen_package,"), nested
        )
        self.assertNotIn("screen_steps", body)

    def test_the_checklist_comes_back_right_after_a_restart(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(pathlib.Path(temporary))

            def adb_run(arguments, timeout=None, check=False):
                if arguments[:3] == [
                    "shell",
                    "cat",
                    "/proc/sys/kernel/random/boot_id",
                ]:
                    return subprocess.CompletedProcess(
                        arguments, 0, self.BOOT_AFTER + "\n"
                    )
                return subprocess.CompletedProcess(arguments, 0, "1\n")

            with mock.patch.object(provisioner, "adb_run", side_effect=adb_run) as adb:
                self.assertEqual(
                    provisioner.connect_after_reboot(self.BOOT_BEFORE),
                    self.BOOT_AFTER,
                )

            self.assertEqual(
                self.commands(adb)[-1],
                ["shell", self.START],
            )

    def test_the_steps_the_run_never_reached_are_finished(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(
                pathlib.Path(temporary), screen_steps=True
            )
            with mock.patch.object(
                provisioner,
                "adb_run",
                return_value=subprocess.CompletedProcess([], 0, ""),
            ) as adb_run:
                provisioner.screen_step(
                    "Setting up the wireless recovery channel", "active"
                )
                provisioner.screen_step(
                    "Keeping ADB alive across restarts", "done"
                )
                provisioner.screen_finish_steps()

            self.assertEqual(
                self.commands(adb_run),
                [
                    [
                        "shell",
                        f"{self.START} --es substep "
                        "'Setting up the wireless recovery channel' "
                        "--es substate 'active'",
                    ],
                    [
                        "shell",
                        f"{self.START} --es substep "
                        "'Keeping ADB alive across restarts' "
                        "--es substate 'done'",
                    ],
                    [
                        "shell",
                        f"{self.START} --es substep "
                        "'Starting from a clean boot' --es substate 'done'",
                    ],
                    [
                        "shell",
                        f"{self.START} --es substep "
                        "'Setting up the wireless recovery channel' "
                        "--es substate 'done'",
                    ],
                    [
                        "shell",
                        f"{self.START} --es substep "
                        "'Restarting to apply the changes' --es substate 'done'",
                    ],
                    [
                        "shell",
                        f"{self.START} --es substep "
                        "'Restarting to check the changes stick' "
                        "--es substate 'done'",
                    ],
                ],
            )

    def test_a_read_only_run_never_touches_the_checklist(self) -> None:
        for read_only in ({"status_only": True}, {"dry_run": True}):
            with self.subTest(**read_only):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = self.started(
                        pathlib.Path(temporary),
                        screen_steps=True,
                        **read_only,
                    )
                    with mock.patch.object(provisioner, "adb_run") as adb_run:
                        provisioner.screen_finish_steps()

                    adb_run.assert_not_called()

    def test_a_failed_run_ticks_no_step_off(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            errors = io.StringIO()
            with (
                mock.patch.object(
                    sys,
                    "argv",
                    [
                        "provision_portal.py",
                        "--serial",
                        "818PGA02P1200D15",
                        "--log-dir",
                        temporary,
                        "--screen-package",
                        self.PACKAGE,
                        "--screen-steps",
                    ],
                ),
                mock.patch.object(
                    PortalProvisioner,
                    "provision",
                    side_effect=ProvisionError("the exploit did not land"),
                ),
                mock.patch.object(
                    PortalProvisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess([], 0, ""),
                ) as adb_run,
                mock.patch.object(sys, "stderr", errors),
            ):
                self.assertEqual(main(), 1)

            self.assertIn("PROVISION_ERROR", errors.getvalue())
            adb_run.assert_not_called()

    def test_the_verification_restarts_tick_the_one_verification_step(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(pathlib.Path(temporary))
            steps: list[str | None] = []
            countdowns: list[tuple[str, int]] = []
            boot = ["boot-0"]

            def reboot(step=None, reason="", seconds=SCREEN_COUNTDOWN_SECONDS):
                steps.append(step)
                countdowns.append((reason, seconds))
                before = boot[0]
                boot[0] = f"boot-{len(steps)}"
                return (before, boot[0])

            with (
                mock.patch.object(provisioner, "reboot", side_effect=reboot),
                mock.patch.object(provisioner, "verify_requested_state"),
                mock.patch.object(provisioner, "write_state"),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                provisioner.verify_across_two_reboots()
                self.assertEqual(
                    steps,
                    ["Restarting to check the changes stick"] * 2,
                )
                self.assertEqual(
                    countdowns,
                    [("Checking the changes stick", 10)] * 2,
                )
                steps.clear()
                countdowns.clear()
                provisioner.verify_across_two_reboots(first_boot=boot[0])
                self.assertEqual(
                    steps, ["Restarting to check the changes stick"]
                )
                self.assertEqual(
                    countdowns,
                    [("Checking the changes stick", 10)],
                )

    def test_the_verification_restarts_use_the_same_countdown_when_steps_are_owned(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(
                pathlib.Path(temporary), screen_steps=True
            )
            countdowns: list[tuple[str, int]] = []
            boot = ["boot-0"]

            def reboot(step=None, reason="", seconds=SCREEN_COUNTDOWN_SECONDS):
                countdowns.append((reason, seconds))
                before = boot[0]
                boot[0] = f"boot-{len(countdowns)}"
                return (before, boot[0])

            with (
                mock.patch.object(provisioner, "reboot", side_effect=reboot),
                mock.patch.object(provisioner, "verify_requested_state"),
                mock.patch.object(provisioner, "write_state"),
                mock.patch.object(sys, "stdout", io.StringIO()),
            ):
                provisioner.verify_across_two_reboots()

            self.assertEqual(countdowns, [("", 10), ("", 10)])

    def test_the_clean_boot_before_an_attempt_carries_its_reason_and_countdown(
        self,
    ) -> None:
        cases = (
            (
                {"permission_grants": True},
                "Loading the exploit. The Portal will restart twice.",
                10,
            ),
            ({"ota_prep": True}, "Loading the exploit", 10),
            ({"permission_grants": True, "screen_steps": True}, "", 10),
        )
        for options, expected_reason, expected_seconds in cases:
            with self.subTest(options=options):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = self.started(pathlib.Path(temporary), **options)
                    target = self.corepattern_target()
                    boot_id = "11111111-1111-1111-1111-111111111111"
                    output = io.StringIO()
                    with (
                        mock.patch.object(provisioner, "connect"),
                        mock.patch.object(
                            provisioner, "verify_target", return_value=target
                        ),
                        mock.patch.object(
                            provisioner,
                            "adb_run",
                            return_value=subprocess.CompletedProcess(
                                [], 1, boot_id + "\n"
                            ),
                        ),
                        mock.patch.object(provisioner, "stage"),
                        mock.patch("provision_portal.build"),
                        mock.patch.object(
                            provisioner, "corepattern_exploit", return_value=True
                        ),
                        mock.patch.object(provisioner, "write_state"),
                        mock.patch.object(provisioner, "reboot") as reboot,
                        mock.patch.object(
                            provisioner,
                            "connect_after_reboot",
                            return_value=boot_id,
                        ),
                        mock.patch.object(
                            provisioner, "verify_across_two_reboots"
                        ),
                        mock.patch.dict(os.environ),
                        mock.patch("provision_portal.time.sleep"),
                        mock.patch.object(sys, "stdout", output),
                    ):
                        os.environ.pop("PORTAL_SKIP_CLEAN_BOOT", None)
                        reboot.return_value = (boot_id, boot_id)
                        provisioner.target = target
                        provisioner.provision()

                reboot.assert_called_once()
                self.assertEqual(
                    reboot.call_args.kwargs,
                    {"reason": expected_reason, "seconds": expected_seconds},
                )

    def test_the_clean_boot_reason_counts_the_restarts_the_run_makes(self) -> None:
        cases = (
            (
                {"permission_grants": True},
                "Loading the exploit. The Portal will restart twice.",
            ),
            (
                {"permission_grants": True, "persistent_wireless_adb": True},
                "Loading the exploit. The Portal will restart three times.",
            ),
            (
                {"permission_grants": True, "ota_prep": True},
                "Loading the exploit",
            ),
            (
                {"permission_grants": True, "kiosk_permissions": True},
                "Loading the exploit. The Portal will restart three times.",
            ),
            (
                {"persistent_wireless_adb": True},
                "Loading the exploit. The Portal will restart three times.",
            ),
            ({"ota_prep": True}, "Loading the exploit"),
        )
        for options, expected_reason in cases:
            with self.subTest(options=options):
                with tempfile.TemporaryDirectory() as temporary:
                    provisioner = self.started(pathlib.Path(temporary), **options)
                    self.assertEqual(
                        provisioner.clean_boot_countdown_reason(), expected_reason
                    )

    def test_a_mixed_grant_run_announces_its_third_restart(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(
                pathlib.Path(temporary),
                permission_grants=True,
                kiosk_permissions=True,
            )
            target = self.corepattern_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            output = io.StringIO()
            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess(
                        [], 1, boot_id + "\n"
                    ),
                ),
                mock.patch.object(provisioner, "stage"),
                mock.patch("provision_portal.build"),
                mock.patch.object(
                    provisioner, "apply_kiosk_permissions"
                ),
                mock.patch.object(
                    provisioner, "corepattern_exploit", return_value=True
                ),
                mock.patch.object(provisioner, "write_state"),
                mock.patch.object(provisioner, "reboot") as reboot,
                mock.patch.object(
                    provisioner,
                    "connect_after_reboot",
                    return_value=boot_id,
                ),
                mock.patch.object(
                    provisioner, "verify_across_two_reboots"
                ) as verify,
                mock.patch.dict(os.environ),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", output),
            ):
                os.environ.pop("PORTAL_SKIP_CLEAN_BOOT", None)
                reboot.return_value = (boot_id, boot_id)
                provisioner.target = target
                provisioner.provision()

            reboot.assert_called_once()
            self.assertEqual(
                reboot.call_args.kwargs,
                {
                    "reason": (
                        "Loading the exploit. The Portal will restart "
                        "three times."
                    ),
                    "seconds": 10,
                },
            )
            verify.assert_called_once_with(first_boot=boot_id)

    def test_the_address_discovery_retry_restart_carries_its_reason(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(
                pathlib.Path(temporary), permission_grants=True, skip_build=True
            )
            target = self.address_discovery_target()
            boot_id = "11111111-1111-1111-1111-111111111111"
            output = io.StringIO()

            def adb_run(arguments, timeout=None, check=False):
                if arguments == ["shell", "cat", "/proc/sys/kernel/random/boot_id"]:
                    return subprocess.CompletedProcess(arguments, 0, boot_id + "\n")
                return subprocess.CompletedProcess(arguments, 1, "")

            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(provisioner, "adb_run", side_effect=adb_run),
                mock.patch.object(provisioner, "stage"),
                mock.patch.object(provisioner, "prepare_exploit_sentinel"),
                mock.patch.object(provisioner, "uninstall_exploit_sentinel"),
                mock.patch.object(
                    provisioner,
                    "kaslr_base",
                    side_effect=ProvisionError("the capture did not land"),
                ),
                mock.patch.object(provisioner, "reboot") as reboot,
                mock.patch.dict(os.environ, {"PORTAL_SKIP_CLEAN_BOOT": "1"}),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", output),
            ):
                reboot.return_value = (boot_id, boot_id)
                provisioner.target = target
                with self.assertRaisesRegex(
                    ProvisionError, "provisioning failed after 1 attempts"
                ):
                    provisioner.provision()

            reboot.assert_called_once()
            self.assertIn(
                "ADDRESS_DISCOVERY_REBOOT reason=unusable-capture",
                output.getvalue(),
            )
            self.assertEqual(
                reboot.call_args.kwargs,
                {"reason": "Reading the kernel addresses again", "seconds": 10},
            )

    def test_the_pc_scripts_carry_the_same_five_step_names(self) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        text = tools.read_text(encoding="utf-8")
        for name in SCREEN_STEPS:
            self.assertIn(f'"{name}"', text, str(tools))
        for path in (
            ROOT.parent / "OpenPortal.ps1",
            ROOT.parent / "ota-server/Revert-PortalFirmware.ps1",
        ):
            if path.is_file():
                self.assertIn(
                    "New-ExploitChecklistSteps",
                    path.read_text(encoding="utf-8"),
                    str(path),
                )

    def test_the_revert_screen_names_the_build_it_moves_to(self) -> None:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        finish = re.search(
            r'Key = "finish";\s+Text = "[^"]+";\s+Detail = "([^"]+)"',
            path.read_text(encoding="utf-8"),
        )
        if not finish:
            self.fail("the revert script has no finish step")
        self.assertIn("$script:FirmwareWord", finish.group(1))
        self.assertNotRegex(finish.group(1), r"\bnew\b")

    def test_the_wait_progress_keeps_the_running_step_own_detail(self) -> None:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        body = re.search(
            r"function Set-OtaScreenProgress \{(.*?)\n\}",
            path.read_text(encoding="utf-8"),
            re.S,
        )
        if not body:
            self.fail("the revert script has no progress function for the wait")
        self.assertNotIn("$script:OtaWaitDetail", body.group(1))
        self.assertIn("$script:OtaStepDetail", body.group(1))

    def test_every_provisioner_call_in_the_pc_scripts_names_the_screen(
        self,
    ) -> None:
        for path in (
            ROOT.parent / "OpenPortal.ps1",
            ROOT.parent / "ota-server/Revert-PortalFirmware.ps1",
        ):
            if not path.is_file():
                self.skipTest(f"{path} is not part of this checkout")
            text = path.read_text(encoding="utf-8")
            calls = text.count("Invoke-Provisioner -PyArgs")
            self.assertGreater(calls, 0, str(path))
            self.assertEqual(
                text.count("--screen-package"), calls, str(path)
            )
            ticking = [
                line
                for line in text.splitlines()
                if "--screen-steps" in line
            ]
            self.assertEqual(len(ticking), 1, str(path))
            self.assertIn("--screen-package", ticking[0], str(path))

    def test_the_pc_scripts_tick_only_steps_their_tables_define(self) -> None:
        for path in (
            ROOT.parent / "OpenPortal.ps1",
            ROOT.parent / "ota-server/Revert-PortalFirmware.ps1",
        ):
            if not path.is_file():
                self.skipTest(f"{path} is not part of this checkout")
            text = path.read_text(encoding="utf-8")
            defined = self.step_table_keys(text)
            self.assertTrue(defined, str(path))
            used = re.findall(r'-Phase (\d+) -Key "([^"]*)"', text)
            self.assertTrue(used, str(path))
            for phase, key in used:
                self.assertIn(key, defined.get(int(phase), set()), str(path))

    def test_the_launcher_puts_the_guard_steps_first(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        built = text.index("New-SetupScreenSteps")
        shown = text.index("Start-SetupScreen", built)
        condition = text.find("if ($wanted.ContainsKey(6)) {", built, shown)
        self.assertNotEqual(condition, -1, str(path))
        reorder = text.index("$script:SetupScreenSteps = @(", condition)
        self.assertLess(reorder, shown, str(path))
        guard = text.index("Where-Object { $_.Phase -eq 6 }", reorder)
        rest = text.index("Where-Object { $_.Phase -ne 6 }", reorder)
        self.assertLess(guard, rest, str(path))

    def test_every_checklist_step_has_a_text_and_a_detail(self) -> None:
        for path in (
            ROOT.parent / "tools/OpenPortalTools.ps1",
            ROOT.parent / "OpenPortal.ps1",
            ROOT.parent / "ota-server/Revert-PortalFirmware.ps1",
        ):
            if not path.is_file():
                self.skipTest(f"{path} is not part of this checkout")
            for line in path.read_text(encoding="utf-8").splitlines():
                if not re.search(r'(?<![\w$])Text = "', line):
                    continue
                self.assertRegex(
                    line,
                    r'(?<![\w$])Detail = (?:"|\$)',
                    f"{path}: {line.strip()}",
                )

    def test_the_helper_countdown_carries_a_reason_and_counts_from_the_given_seconds(
        self,
    ) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        body = re.search(
            r"function Show-SetupScreenCountdown \{(.*?)\n\}",
            tools.read_text(encoding="utf-8"),
            re.S,
        )
        if not body:
            self.fail("the helper has no countdown function")
        countdown = body.group(1)
        self.assertRegex(countdown, r"\[int\]\$Seconds = 10")
        self.assertRegex(
            countdown, r"for \(\$n = \$Seconds; \$n -ge 1; \$n--\)"
        )
        self.assertIn("--es countdown '", countdown)
        self.assertIn("--es countdownreason '", countdown)
        # Every count carries a token, and the screen's Reboot now button logs it back.
        self.assertIn("--es countdowntoken '", countdown)
        self.assertIn("Test-SetupScreenRebootNow $token", countdown)

    def test_the_helper_reads_the_screens_reboot_now_request_by_its_token(self) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        body = re.search(
            r"function Test-SetupScreenRebootNow \{(.*?)\n\}",
            tools.read_text(encoding="utf-8"),
            re.S,
        )
        if not body:
            self.fail("the helper has no reboot-now check")
        check = body.group(1)
        self.assertIn("logcat -d -s PortalSetupScreen:I", check)
        self.assertIn("REBOOT_NOW token=", check)

    def test_the_helper_countdown_stops_when_the_screen_asks_to_restart_now(
        self,
    ) -> None:
        script = self.screen_harness(
            """
$script:SetupScreenLive = $true
$script:SetupScreenPackage = 'dev.portal.setupscreen'
$script:Sent = New-Object System.Collections.Generic.List[string]
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $joined = $AdbArgs -join ' '
    if ($joined -match 'logcat') {
        if ($script:Sent.Count -ge 2) {
            $token = [regex]::Match($script:Sent[0], "--es countdowntoken '([0-9a-f]+)'").Groups[1].Value
            return [pscustomobject]@{ Output = "REBOOT_NOW token=$token"; Code = 0 }
        }
        return [pscustomobject]@{ Output = ''; Code = 0 }
    }
    $script:Sent.Add($joined)
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
function Start-Sleep { param([int]$Seconds) }
Show-SetupScreenCountdown
Write-Output ('COUNT: ' + $script:Sent.Count)
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # The screen asked on the second count, so only two are sent.
        self.assertIn("COUNT: 2", result.stdout)

    def test_the_failure_send_keeps_the_title_and_leaves_the_items_alone(
        self,
    ) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        body = re.search(
            r"function Show-SetupScreenFailure \{(.*?)\n\}",
            tools.read_text(encoding="utf-8"),
            re.S,
        )
        if not body:
            self.fail("the helper has no failure function")
        failure = body.group(1)
        self.assertIn("$script:SetupScreenTitle", failure)
        self.assertIn('"error":', failure)
        self.assertNotIn("groups", failure)
        self.assertNotIn("failed", failure)
        self.assertNotIn("Update-SetupScreen", failure)

    def test_the_item_list_carries_each_steps_own_detail(self) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        body = re.search(
            r"function Update-SetupScreen \{(.*?)\n\}",
            tools.read_text(encoding="utf-8"),
            re.S,
        )
        if not body:
            self.fail("the helper has no state update function")
        items = re.search(
            r"\$items = @\(\)(.*?)\$finishedText", body.group(1), re.S
        )
        if not items:
            self.fail("the state update builds no item list")
        self.assertIn('"detail":', items.group(1))
        self.assertIn(
            "ConvertTo-ScreenJsonString $step.Detail", items.group(1)
        )

    def test_the_state_payload_is_valid_json(self) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        script = self.screen_harness(
            """
# The stubs come after the dot-source, so the real functions are never reached.
$script:Captured = ''
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $script:Captured = ($AdbArgs -join ' ')
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
$script:SetupScreenLive = $true
$script:SetupScreenSteps = @(
    [pscustomobject]@{
        Phase = 1; Key = 'one'; Text = 'First step'
        Detail = 'Doing the first thing.'; State = 'active'; Items = @()
    }
    [pscustomobject]@{
        Phase = 2; Key = ''; Text = 'Second phase'
        Detail = ''; State = 'pending'
        Items = @(
            [pscustomobject]@{
                Key = 'sub'; Text = 'Child step'
                Detail = 'Doing the child thing.'; State = 'pending'
            }
        )
    }
)
Update-SetupScreen
Write-Output ('COMMAND: ' + $script:Captured)
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        command = re.search(r"^COMMAND: (.*)$", result.stdout, re.M)
        if not command:
            self.fail("the harness sent no state command")
        payload = re.search(r"--es state '(.*)'$", command.group(1).strip())
        if not payload:
            self.fail("the state command carries no payload")
        state = json.loads(payload.group(1).replace('\\"', '"'))
        self.assertEqual(state["title"], "Setting up your Portal")
        self.assertEqual(
            [group["title"] for group in state["groups"]],
            ["Phase 1", "Phase 2"],
        )
        first = state["groups"][0]["items"][0]
        self.assertEqual(first["text"], "First step")
        self.assertEqual(first["state"], "active")
        self.assertEqual(first["detail"], "Doing the first thing.")
        self.assertEqual(state["detail"], "Doing the first thing.")
        child = state["groups"][1]["items"][0]["items"][0]
        self.assertEqual(child["text"], "Child step")
        self.assertEqual(child["detail"], "Doing the child thing.")

    def test_a_phase_entry_with_steps_but_no_item_keeps_its_steps(self) -> None:
        script = self.screen_harness(
            """
$catalogue = @(
    @{ n = 1; label = "Finding the Portal" }
)
$wanted = @{ 1 = $true }
$screenText = @{
    1 = @{ Steps = @(
        @{ Key = 'first';  Text = 'Read the build number'; Detail = 'First child.' }
        @{ Key = 'second'; Text = 'Check the version';     Detail = 'Second child.' }
    ) }
}
$steps = New-SetupScreenSteps -Catalogue $catalogue -Wanted $wanted -ScreenText $screenText
$phase = $steps[0]
Write-Output ('PHASE-TEXT: ' + $phase.Text)
Write-Output ('CHILD-COUNT: ' + $phase.Items.Count)
Write-Output ('CHILD-TEXTS: ' + ((@($phase.Items | ForEach-Object { $_.Text }) -join ';')))
$script:Captured = ''
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $script:Captured = ($AdbArgs -join ' ')
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
$script:SetupScreenLive = $true
$script:SetupScreenSteps = $steps
Update-SetupScreen
Write-Output ('COMMAND: ' + $script:Captured)
"""
        )
        result = self.run_screen_powershell(script)
        state = self.state_payload(result)
        self.assertIn("PHASE-TEXT: Finding the Portal", result.stdout)
        self.assertIn("CHILD-COUNT: 2", result.stdout)
        self.assertIn(
            "CHILD-TEXTS: Read the build number;Check the version",
            result.stdout,
        )
        self.assertEqual(
            [group["title"] for group in state["groups"]],
            ["Finding the Portal"],
        )
        item = state["groups"][0]["items"][0]
        self.assertEqual(item["text"], "Finding the Portal")
        self.assertEqual(
            [child["text"] for child in item["items"]],
            ["Read the build number", "Check the version"],
        )

    def test_the_group_headings_are_the_short_phase_numbers_the_labels_or_the_given_heading(self) -> None:
        script = self.screen_harness(
            """
$catalogue = @(
    @{ n = 1; label = "Phase 1 - root exploit + TCP 5555 recovery channel" }
    @{ n = 2; label = "Giving the Portal a way back in" }
    @{ n = 6; label = "Phase 6 - block Meta's OTA updates (on-device DNS guard)"; heading = "Blocking Meta's updates first" }
)
$wanted = @{ 1 = $true; 2 = $true; 6 = $true }
$screenText = @{
    1 = @{ Item = "Getting root access"; Steps = @(
        @{ Key = 'clean-boot'; Text = 'Starting from a clean boot'; Detail = 'Clean.' }
        @{ Key = 'verify';     Text = 'Restarting to check the changes stick'; Detail = 'Verify.' }
    ) }
    2 = @{ Text = "Pointing the Portal at this PC"; Detail = "Quick." }
}
$steps = New-SetupScreenSteps -Catalogue $catalogue -Wanted $wanted -ScreenText $screenText
foreach ($phase in $steps) { Write-Output ('HEADING: ' + $phase.Heading) }
$script:Captured = ''
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $script:Captured = ($AdbArgs -join ' ')
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
$script:SetupScreenLive = $true
$script:SetupScreenSteps = $steps
Update-SetupScreen
Write-Output ('COMMAND: ' + $script:Captured)
"""
        )
        result = self.run_screen_powershell(script)
        state = self.state_payload(result)
        headings = re.findall(r"^HEADING: (.*)$", result.stdout, re.M)
        self.assertEqual(
            headings,
            [
                "Phase 1",
                "Giving the Portal a way back in",
                "Blocking Meta's updates first",
            ],
        )
        self.assertEqual(
            [group["title"] for group in state["groups"]], headings
        )

    def test_the_checklist_functions_tick_and_settle_the_steps(self) -> None:
        script = self.screen_harness(
            """
$catalogue = @(
    @{ n = 1; label = "Phase 1 - root exploit + TCP 5555 recovery channel" }
    @{ n = 2; label = "Phase 2 - install the real Google stack (no stub)" }
    @{ n = 3; label = "Phase 3 - grant the Google apps their signature|privileged permissions" }
    @{ n = 4; label = "Phase 4 - allow Play Store installs + verify Google Services" }
)
$wanted = @{ 1 = $true; 2 = $true; 3 = $true; 4 = $true }
$screenText = @{
    1 = @{ Item = "Getting root access"; Steps = @(
        @{ Key = 'clean-boot'; Text = 'Starting from a clean boot'; Detail = 'Clean.' }
        @{ Key = 'wireless';   Text = 'Setting up the wireless recovery channel'; Detail = 'Wireless.' }
        @{ Key = 'verify';     Text = 'Restarting to check the changes stick'; Detail = 'Verify.' }
    ) }
    2 = @{ Steps = @(
        @{ Key = 'framework'; Text = 'Install the Google framework'; Detail = 'Framework.' }
    ) }
    3 = @{ Text = "Fixing the app permissions"; Detail = "Text only." }
    4 = @{ Text = "Allow Meta updates again"; Detail = "Text only." }
}
$script:SetupScreenSteps = New-SetupScreenSteps -Catalogue $catalogue -Wanted $wanted -ScreenText $screenText

Start-SetupScreenPhase 1
Write-Output ('ACTIVE-1: ' + (Get-SetupScreenActiveStep).Text)
Write-Output ('RUNNING-1: ' + $script:SetupScreenPhase)
Set-SetupScreenStep -Phase 1 -Key 'wireless' -State 'skipped'
Set-SetupScreenStep -Phase 1 -Key 'verify' -State 'done'
Complete-SetupScreenPhase
$states = (@($script:SetupScreenSteps[0].Items | ForEach-Object { $_.Key + '=' + $_.State }) -join ',')
Write-Output ('STATES-1: ' + $states)
Write-Output ('RUNNING-AFTER-1: ' + $script:SetupScreenPhase)
Write-Output ('ACTIVE-AFTER-1: ' + [bool](Get-SetupScreenActiveStep))

Start-SetupScreenPhase 2
Write-Output ('ACTIVE-2: ' + (Get-SetupScreenActiveStep).Key)
Complete-SetupScreenPhase
Settle-SetupScreenPhase 3
Start-SetupScreenPhase 3
Write-Output ('SETTLED-3: ' + $script:SetupScreenSteps[2].State)
Write-Output ('RUNNING-AFTER-3: ' + $script:SetupScreenPhase)
Settle-SetupScreenPhase 4 -Skipped
Write-Output ('SETTLED-4: ' + $script:SetupScreenSteps[3].State)
Write-Output ('ACTIVE-END: ' + [bool](Get-SetupScreenActiveStep))
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ACTIVE-1: Starting from a clean boot", result.stdout)
        self.assertIn("RUNNING-1: 1", result.stdout)
        self.assertIn(
            "STATES-1: clean-boot=done,wireless=skipped,verify=done",
            result.stdout,
        )
        self.assertIn("RUNNING-AFTER-1: 0", result.stdout)
        self.assertIn("ACTIVE-AFTER-1: False", result.stdout)
        self.assertIn("ACTIVE-2: framework", result.stdout)
        self.assertIn("SETTLED-3: done", result.stdout)
        self.assertIn("RUNNING-AFTER-3: 0", result.stdout)
        self.assertIn("SETTLED-4: skipped", result.stdout)
        self.assertIn("ACTIVE-END: False", result.stdout)

    def test_the_exploit_wait_leaves_a_step_running(self) -> None:
        boot_id = "11111111-1111-1111-1111-111111111111"
        with tempfile.TemporaryDirectory() as temporary:
            provisioner = self.started(
                pathlib.Path(temporary),
                persistent_wireless_adb=True,
                screen_steps=True,
            )
            target = self.corepattern_target()
            output = io.StringIO()
            seen: list[dict[str, str]] = []

            def substep_states(commands: list[list[str]]) -> dict[str, str]:
                states: dict[str, str] = {}
                for command in commands:
                    text = " ".join(command)
                    name = re.search(r"--es substep '([^']+)'", text)
                    state = re.search(r"--es substate '([^']+)'", text)
                    if name and state:
                        states[name.group(1)] = state.group(1)
                return states

            def corepattern_exploit(attempt: int) -> bool:
                seen.append(substep_states(self.commands(adb)))
                return True

            with (
                mock.patch.object(provisioner, "connect"),
                mock.patch.object(
                    provisioner, "verify_target", return_value=target
                ),
                mock.patch.object(
                    provisioner,
                    "adb_run",
                    return_value=subprocess.CompletedProcess(
                        [], 1, boot_id + "\n"
                    ),
                ) as adb,
                mock.patch.object(provisioner, "stage"),
                mock.patch("provision_portal.build"),
                mock.patch.object(
                    provisioner,
                    "install_uid1000_runtime_payload",
                ),
                mock.patch.object(
                    provisioner, "prepare_camera_light_install"
                ),
                mock.patch.object(
                    provisioner, "disable_adb_authorization_timeout"
                ),
                mock.patch.object(
                    provisioner,
                    "corepattern_exploit",
                    side_effect=corepattern_exploit,
                ),
                mock.patch.object(provisioner, "verify_requested_state"),
                mock.patch.object(provisioner, "write_state"),
                mock.patch.object(
                    provisioner,
                    "reboot",
                    return_value=(boot_id, boot_id),
                ),
                mock.patch.object(
                    provisioner,
                    "connect_after_reboot",
                    return_value=boot_id,
                ),
                mock.patch.object(
                    provisioner, "verify_across_two_reboots"
                ),
                mock.patch.object(provisioner, "push_text_atomic"),
                mock.patch.dict(os.environ),
                mock.patch("provision_portal.time.sleep"),
                mock.patch.object(sys, "stdout", output),
            ):
                os.environ.pop("PORTAL_SKIP_CLEAN_BOOT", None)
                provisioner.target = target
                provisioner.provision()

        self.assertEqual(len(seen), 1)
        self.assertEqual(
            seen[0]["Starting from a clean boot"], "done"
        )
        self.assertEqual(
            [name for name, state in seen[0].items() if state == "active"],
            ["Setting up the wireless recovery channel"],
        )

    def test_the_revert_screen_leaves_out_the_full_runs_restarts(self) -> None:
        revert = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not revert.is_file() or not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        # The revert's root phase makes the clean boot only, so its first root-work
        # step must not promise the restarts the full run makes.
        self.assertIn(
            "New-ExploitChecklistSteps -CleanBootOnly",
            revert.read_text(encoding="utf-8"),
        )
        script = self.screen_harness(
            """
$full = @(New-ExploitChecklistSteps | Where-Object { $_.Key -eq 'clean-boot' })[0]
$single = @(New-ExploitChecklistSteps -CleanBootOnly | Where-Object { $_.Key -eq 'clean-boot' })[0]
Write-Output ('FULL: ' + $full.Detail)
Write-Output ('SINGLE: ' + $single.Detail)
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        details = {
            name: detail.strip()
            for name, detail in re.findall(
                r"^(FULL|SINGLE): (.*)$", result.stdout, re.M
            )
        }
        self.assertEqual(
            details.get("FULL"),
            "The Portal restarts so the exploit begins fresh. "
            "Two more restarts follow.",
        )
        self.assertEqual(
            details.get("SINGLE"),
            "The Portal restarts so the exploit begins fresh.",
        )

    def test_a_phase_never_turns_a_skipped_step_into_done(self) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        body = re.search(
            r"function Complete-SetupScreenPhase \{(.*?)\n\}",
            tools.read_text(encoding="utf-8"),
            re.S,
        )
        if not body:
            self.fail("the helper has no phase completion function")
        self.assertIn('-ne "skipped"', body.group(1))

    def test_a_phase_can_be_settled_as_skipped(self) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        body = re.search(
            r"function Settle-SetupScreenPhase \{(.*?)\n\}",
            tools.read_text(encoding="utf-8"),
            re.S,
        )
        if not body:
            self.fail("the helper has no phase settle function")
        settle = body.group(1)
        self.assertIn("[switch]$Skipped", settle)
        self.assertIn('"skipped"', settle)
        self.assertIn('"done"', settle)

    def test_the_declined_steps_are_marked_skipped(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        for decline, mark in (
            (
                r"if \(-not \$doBlock\) \{",
                r"Settle-SetupScreenPhase 6 -Skipped",
            ),
            (
                r"if \(-not \$doInstall\) \{",
                r'Set-SetupScreenStep -Phase 5 -Key "install" -State "skipped"',
            ),
            (
                r"if \(-not \$doAllow\) \{",
                r'Set-SetupScreenStep -Phase 7 -Key "\w+" -State "skipped"',
            ),
        ):
            with self.subTest(decline=decline):
                branch = re.search(decline + r"(.*?)\n\s*return", text, re.S)
                if not branch:
                    self.fail(f"the launcher has no decline path: {decline}")
                self.assertRegex(branch.group(1), mark, str(path))

    def test_the_needs_internet_dialog_is_asked_for_and_answered(self) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        text = tools.read_text(encoding="utf-8")
        self.assertIn("--es dialog needs_internet", text)
        self.assertIn("--es dialogtoken '", text)
        self.assertIn("--es dialog none", text)
        self.assertIn("logcat -d -s PortalSetupScreen:I", text)
        self.assertIn(
            "DIALOG_RESULT token=$token action=(settings|cancel)", text
        )
        self.assertIn("Test-PortalWifiAddress", text)

    def test_the_needs_internet_dialog_clears_on_the_portal_wifi_address(self) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        body = re.search(
            r"function Show-PortalNeedsWifi \{(.*?)\n\}",
            tools.read_text(encoding="utf-8"),
            re.S,
        )
        if not body:
            self.fail("the helper has no needs-wifi dialog function")
        dialog = body.group(1)
        self.assertIn("Test-PortalWifiAddress", dialog)
        self.assertNotIn("google.com", dialog)
        self.assertNotIn("packet loss", dialog)

    def test_the_needs_internet_dialog_leaves_the_portal_settings_screen_alone(
        self,
    ) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        body = re.search(
            r"function Show-PortalNeedsWifi \{(.*?)\n\}",
            tools.read_text(encoding="utf-8"),
            re.S,
        )
        if not body:
            self.fail("the helper has no needs-wifi dialog function")
        dialog = body.group(1)
        self.assertIn("Test-PortalSettingsInFront", dialog)
        # The address is still checked while the question is held back.
        self.assertIn("Test-PortalWifiAddress", dialog)

    def test_the_needs_internet_dialog_answer_wait_has_a_deadline(self) -> None:
        dialog = self.needs_wifi_dialog_body()
        answer_wait = re.search(r"\$answer = \"\"(.*?)\n        \}", dialog, re.S)
        if not answer_wait:
            self.fail("the helper has no wait for the answer")
        wait = answer_wait.group(1)
        self.assertIn("DIALOG_RESULT token=$token action=(settings|cancel)", wait)
        self.assertIn("$answerDeadline = (Get-Date).AddSeconds(", wait)
        timed_out = re.search(
            r"elseif \(\(Get-Date\) -ge \$answerDeadline\) \{(.*?)\n            \}",
            wait,
            re.S,
        )
        if not timed_out:
            self.fail("the answer wait has no deadline branch")
        self.assertIn("throw", timed_out.group(1))
        self.assertIn("did not answer the question", timed_out.group(1))

    def test_the_needs_internet_dialog_reports_each_way_it_can_stop(self) -> None:
        dialog = self.needs_wifi_dialog_body()
        # Every stop that is not the user's own answer says what went wrong, so the
        # caller's "join a Wi-Fi network" line is only used for the user's cancel.
        self.assertIn("could not be put on its screen", dialog)
        self.assertIn("stopped answering ADB", dialog)
        self.assertIn("did not answer the question", dialog)
        self.assertEqual(dialog.count("return $false"), 2)
        self.assertNotIn("Join a Wi-Fi network on the Portal", dialog)

    def test_the_launcher_asks_for_wifi_before_the_exploit_runs(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        live = text.index("Already at step 1")
        asked = text.index("Show-PortalNeedsWifi", live)
        self.assertLess(
            asked, text.index("Invoke-Provisioner -PyArgs", asked), str(path)
        )

    def test_the_launcher_phase_one_gate_stops_with_the_network_it_needs(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        gate = re.search(r"if \(-not \(Get-PortalIp\)\) \{(.*?)\n    \}", text, re.S)
        if not gate:
            self.fail("the launcher has no phase 1 connection gate")
        self.assertIn("Show-PortalNeedsWifi", gate.group(1))
        self.assertIn("Wi-Fi network", gate.group(1))
        self.assertNotIn("internet", gate.group(1))

    def test_the_launcher_phase_one_gate_says_what_needs_the_wifi_address(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        comment = re.search(
            r"((?:[ \t]*# .*\n)+)[ \t]*if \(-not \(Get-PortalIp\)\) \{",
            path.read_text(encoding="utf-8"),
        )
        if not comment:
            self.fail("the launcher has no phase 1 connection gate")
        note = " ".join(
            line.strip().lstrip("#").strip()
            for line in comment.group(1).splitlines()
        )
        self.assertIn("recovery channel", note)
        self.assertIn("the check after the run", note)
        self.assertNotIn("exploit", note)

    def test_the_revert_never_asks_the_portal_for_internet_before_the_download(
        self,
    ) -> None:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        text = path.read_text(encoding="utf-8")
        # The firmware comes from this PC over the local network, so the run must not
        # gate the download on the Portal reaching the internet; the redirect check
        # before the watch proves the Portal can reach the PC that serves it.
        self.assertNotIn("Show-PortalNeedsInternet", text)
        self.assertNotIn("Show-PortalNeedsWifi", text)
        self.assertNotIn("Test-PortalInternet", text)
        redirect = text.rindex(
            "Wait-RedirectToPc -Target $pcAddress -TimeoutSeconds 60"
        )
        self.assertLess(
            redirect,
            text.index("Watch-OtaProgress -FirmwareBytes", redirect),
            str(path),
        )

    def test_both_scripts_beat_the_screen_and_stop_the_beat_in_the_finally(
        self,
    ) -> None:
        for path in (
            ROOT.parent / "OpenPortal.ps1",
            ROOT.parent / "ota-server/Revert-PortalFirmware.ps1",
        ):
            if not path.is_file():
                self.skipTest(f"{path} is not part of this checkout")
            text = path.read_text(encoding="utf-8")
            live = re.search(r"^[ \t]*Start-SetupScreen[ \t]*$", text, re.M)
            if not live:
                self.fail(f"{path} never puts the setup screen up")
            self.assertIn(
                "Start-SetupScreenHeartbeat", text[live.end() :], str(path)
            )
            settled = re.search(r"^finally \{(.*?)^\}", text, re.S | re.M)
            if not settled:
                self.fail(f"{path} has no finally block")
            self.assertIn(
                "Stop-SetupScreenHeartbeat", settled.group(1), str(path)
            )

    def test_the_helper_exposes_an_in_process_beat_and_a_stop(self) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        text = tools.read_text(encoding="utf-8")
        start = re.search(
            r"function Start-SetupScreenHeartbeat \{(.*?)^\}",
            text,
            re.S | re.M,
        )
        stop = re.search(
            r"function Stop-SetupScreenHeartbeat \{(.*?)^\}",
            text,
            re.S | re.M,
        )
        if not start or not stop:
            self.fail("the helper has no heartbeat functions")
        beat = start.group(1)
        self.assertIn("[powershell]::Create()", beat)
        self.assertIn(".BeginInvoke()", beat)
        self.assertNotIn("Start-Job", beat)
        self.assertIn("$script:SetupScreenHeartbeat", beat)
        self.assertIn("$script:SetupScreenLive", beat)
        self.assertIn("Get-AdbPath", beat)
        self.assertIn("Get-DeviceArgs", beat)
        self.assertIn("$script:SetupScreenBeatProperty", beat)
        # The beat stamps a property, which never brings the screen to the front.
        self.assertIn("setprop", beat)
        self.assertNotIn("am broadcast", beat)
        self.assertNotIn("am start", beat)
        # Every beat has to carry a new value, or the screen reads it as no beat at all.
        self.assertIn("[DateTime]::UtcNow.Ticks", beat)
        self.assertLess(beat.index("UtcNow.Ticks"), beat.index("$beat.Start()"))
        self.assertIn("RedirectStandardOutput = $true", beat)
        self.assertIn("RedirectStandardError = $true", beat)
        # The redirected output has to be read or a chatty beat blocks on the pipe.
        self.assertIn("$beat.BeginOutputReadLine()", beat)
        self.assertIn("$beat.BeginErrorReadLine()", beat)
        # Each beat goes out on the beat's own schedule, without waiting for the last.
        self.assertIn("Start-Sleep -Milliseconds $PeriodMs", beat)
        # A beat still going when it is too old is killed so they cannot pile up.
        self.assertIn("$live.Age.ElapsedMilliseconds -ge $MaxAgeMs", beat)
        self.assertIn("$live.Beat.Kill()", beat)
        # The first beat goes at once, before the first sleep.
        self.assertLess(beat.index("$beat.Start()"), beat.index("Start-Sleep"))
        # Stopping kills every beat still running, so none is left behind.
        cleanup = re.search(r"\} finally \{(.*?)^            \}", beat, re.S | re.M)
        if not cleanup:
            self.fail("the beat loop has no cleanup for a stop")
        self.assertIn("$live.Beat.Kill()", cleanup.group(1))
        self.assertIn("$script:SetupScreenHeartbeat", stop.group(1))
        self.assertIn(".Stop()", stop.group(1))
        self.assertIn(".Dispose()", stop.group(1))
        # The beats have to come inside the screen's fifteen-second silence, and the age
        # limit has to be generous enough that a slow beat still lands.
        period = re.search(r"\$script:SetupScreenBeatPeriodMs = (\d+)", text)
        age = re.search(r"\$script:SetupScreenBeatMaxAgeMs = (\d+)", text)
        if not period or not age:
            self.fail("the helper has no beat period and age limit")
        self.assertLess(int(period.group(1)), 15000)
        self.assertGreater(int(age.group(1)), 15000)
        # The screen has to watch the property the helper stamps.
        prop = re.search(r'\$script:SetupScreenBeatProperty = "([^"]+)"', text)
        if not prop:
            self.fail("the helper has no beat property")
        reader = ROOT / "setup-screen/src/dev/portal/setupscreen/BeatReader.java"
        if not reader.is_file():
            self.fail("the setup screen has no beat reader")
        self.assertIn(f'"{prop.group(1)}"', reader.read_text(encoding="utf-8"))

    def test_the_finished_screen_takes_the_beat_down_before_it_goes_away(
        self,
    ) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        body = re.search(
            r"function Complete-SetupScreen \{(.*?)^\}",
            tools.read_text(encoding="utf-8"),
            re.S | re.M,
        )
        if not body:
            self.fail("the helper has no screen completion function")
        complete = body.group(1)
        self.assertIn("Stop-SetupScreenHeartbeat", complete)
        self.assertLess(
            complete.index("Stop-SetupScreenHeartbeat"),
            complete.index("uninstall"),
        )

    def test_the_screen_offers_exit_and_reboot_now_buttons(self) -> None:
        activity = (
            ROOT / "setup-screen/src/dev/portal/setupscreen/SetupActivity.java"
        )
        if not activity.is_file():
            self.fail("the setup screen has no activity")
        text = activity.read_text(encoding="utf-8")
        # The error banner carries an Exit button, wired to the handler that closes the
        # screen for good.
        self.assertIn('createActionButton("Exit"', text)
        exit_wired = re.search(
            r'(\w+) = createActionButton\("Exit"[^;]*;\s*\1\.setOnClickListener\(',
            text,
            re.S,
        )
        self.assertIsNotNone(
            exit_wired, "the Exit button is not wired to a click handler"
        )
        exit_body = re.search(
            r"private void exitApp\(\) \{(.*?)\n    \}", text, re.S
        )
        if not exit_body:
            self.fail("the setup screen has no exit handler")
        self.assertIn("setPcGone(this)", exit_body.group(1))
        self.assertIn("finish()", exit_body.group(1))
        # The countdown panel carries a Reboot now button, wired to the handler that
        # logs the count's token.
        self.assertIn('createActionButton("Reboot now"', text)
        reboot_wired = re.search(
            r'(\w+) = createActionButton\("Reboot now"[^;]*;\s*\1\.setOnClickListener\('
            r'.*?"REBOOT_NOW token=" \+ countdownToken',
            text,
            re.S,
        )
        self.assertIsNotNone(
            reboot_wired, "the Reboot now button is not wired to a click handler"
        )
        # The token extra the scripts send must match the one the app reads.
        self.assertIn('EXTRA_COUNTDOWN_TOKEN = "countdowntoken"', text)

    def test_the_launcher_can_stop_on_purpose_to_show_the_failure_screen(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        self.assertIn("[switch]$SimulateFailure", text)
        # The stop happens after the phase's first step is marked running, so the
        # failure screen marks that step rather than showing a bare banner.
        active = text.index("Start-SetupScreenPhase $ph.n")
        stop = text.index("if ($SimulateFailure) {", active)
        self.assertLess(active, stop)
        self.assertIn("Show-SetupScreenFailure", text)

    def test_the_launcher_opens_the_play_store_once_to_start_google_services(
        self,
    ) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        body = re.search(
            r"function Start-PortalGoogleApps \{(.*?)^\}",
            path.read_text(encoding="utf-8"),
            re.S | re.M,
        )
        if not body:
            self.fail("the launcher has no Google Services wake-up")
        harness = r"""
$script:Log = New-Object System.Collections.Generic.List[string]
$script:Monkey = '__MONKEY__'
$script:Pids = '__PIDS__'
function Write-Notice { param([string]$m) $script:Log.Add("NOTICE: $m") }
function Show-SetupScreen { $script:Log.Add('SCREEN') }
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $script:Log.Add('ADB: ' + ($AdbArgs -join ' '))
    $joined = $AdbArgs -join ' '
    if ($joined -match 'monkey') {
        return [pscustomobject]@{ Output = $script:Monkey; Code = 0 }
    }
    if ($joined -match 'pidof') {
        return [pscustomobject]@{ Output = $script:Pids; Code = 0 }
    }
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
function Start-PortalGoogleApps {__BODY__
}

Start-PortalGoogleApps -TimeoutSeconds 1
foreach ($line in $script:Log) { 'LOG: ' + $line }
"""

        def run(monkey: str, pids: str) -> list[str]:
            script = self.screen_harness(
                harness.replace("__BODY__", body.group(1))
                .replace("__MONKEY__", monkey)
                .replace("__PIDS__", pids)
            )
            result = self.run_screen_powershell(script)
            self.assertEqual(
                result.returncode, 0, result.stdout + result.stderr
            )
            return [
                line[len("LOG: ") :]
                for line in result.stdout.splitlines()
                if line.startswith("LOG: ")
            ]

        log = run("Events injected: 1", "4242")
        self.assertIn(
            "ADB: shell monkey -p com.android.vending -c "
            "android.intent.category.LAUNCHER 1",
            log,
        )
        self.assertIn(
            "ADB: shell pidof com.google.process.gservices",
            log,
        )
        self.assertFalse(
            any("gapps" in line for line in log if "pidof" in line)
        )
        self.assertIn("ADB: shell input keyevent KEYCODE_HOME", log)
        self.assertIn("SCREEN", log)
        self.assertEqual(
            [line for line in log if line.startswith("NOTICE: ")], []
        )

        log = run("** No activities found to run, monkey aborted.", "")
        self.assertIn(
            "NOTICE: The Play Store did not open, so the Portal's ID may not "
            "be readable yet.",
            log,
        )
        self.assertNotIn(
            "ADB: shell pidof com.google.process.gservices",
            log,
        )

        log = run("Events injected: 1", "")
        self.assertIn(
            "NOTICE: Google Services did not start, so the Portal's ID may "
            "not be readable yet.",
            log,
        )

    def test_the_registration_box_carries_the_page_and_the_id(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        body = re.search(
            r"function Show-PlayProtectRegistration \{(.*?)^\}",
            text,
            re.S | re.M,
        )
        command = re.search(
            r"function Get-PortalGsfIdCommand \{(.*?)^\}",
            text,
            re.S | re.M,
        )
        if not body or not command:
            self.fail("the launcher has no registration box or ID command")
        harness = r"""
$script:PlayProtectUrl = 'https://www.google.com/android/uncertified'
$script:GsfHex = __HEX__
$script:GsfDecimal = __DECIMAL__
$script:CopiedHex = __COPIED_HEX__
$script:CopiedDecimal = __COPIED_DECIMAL__
$script:Answer = __ANSWER__
$script:Route = '__ROUTE__'
$script:PythonExe = 'C:\fake\resolved-python.exe'
$script:Serial = '192.0.2.1:5555'
$ToolRoot = 'C:\fake tool root'
$script:Log = New-Object System.Collections.Generic.List[string]
$script:Opened = ''
function Get-PythonPath { return 'C:\fake\resolved-python.exe' }
function Get-AdbPath { return 'C:\fake\adb.exe' }
function Get-PortalRootRoute { return $script:Route }
function Write-InfoBox {
    param([string[]]$Lines)
    foreach ($line in $Lines) { $script:Log.Add('BOX: ' + $line) }
}
function Get-PortalGsfId {
    if (-not $script:GsfHex) { return $null }
    return [pscustomobject]@{ Hex = $script:GsfHex; Decimal = $script:GsfDecimal }
}
function Read-YesNo {
    param(
        [Parameter(Mandatory)][string]$Prompt,
        [Parameter(Mandatory)][string]$Invalid
    )
    $script:Log.Add('ASK')
    return $script:Answer
}
function Start-Process { param([string]$FilePath) $script:Opened = $FilePath }
function Get-PortalGsfIdCommand {__COMMAND__
}
function Ask-PortalGsfIdCopy {
    param([switch]$ScreenRemoved)
    $script:Log.Add('ASK-COPY screen-removed=' + $ScreenRemoved)
    if ($script:CopiedHex) {
        $script:GsfHex = $script:CopiedHex
        $script:GsfDecimal = $script:CopiedDecimal
    }
}
function Show-PlayProtectRegistration {__BODY__
}

Show-PlayProtectRegistration
foreach ($line in $script:Log) { 'LOG: ' + $line }
'OPENED: ' + $script:Opened
"""

        def run(
            hexadecimal: str,
            decimal: str,
            answer: str,
            copied_hex: str = "''",
            copied_decimal: str = "''",
            route: str = "corepattern",
        ) -> str:
            script = self.screen_harness(
                harness.replace("__BODY__", body.group(1))
                .replace("__COMMAND__", command.group(1))
                .replace("__HEX__", hexadecimal)
                .replace("__DECIMAL__", decimal)
                .replace("__COPIED_HEX__", copied_hex)
                .replace("__COPIED_DECIMAL__", copied_decimal)
                .replace("__ANSWER__", answer)
                .replace("__ROUTE__", route)
            )
            result = self.run_screen_powershell(script)
            self.assertEqual(
                result.returncode, 0, result.stdout + result.stderr
            )
            return result.stdout

        with_id = run("'37e5cf893c8f714c'", "'4027853630086279500'", "$true")
        self.assertIn(
            "BOX:   https://www.google.com/android/uncertified", with_id
        )
        self.assertIn("BOX:   37e5cf893c8f714c", with_id)
        self.assertIn("BOX:   4027853630086279500", with_id)
        self.assertIn("ASK", with_id)
        self.assertIn(
            "OPENED: https://www.google.com/android/uncertified", with_id
        )
        self.assertNotIn("ASK-COPY", with_id)

        without_id = run("''", "''", "$false")
        self.assertIn(
            "BOX:   https://www.google.com/android/uncertified", without_id
        )
        self.assertIn("ASK-COPY screen-removed=True", without_id)
        self.assertIn("Re-run OpenPortal and answer [Y]", without_id)
        self.assertIn("open it once so Google Services writes the ID", without_id)
        self.assertIn("gsf_id.py", without_id)
        self.assertIn("resolved-python.exe", without_id)
        self.assertIn("C:\\fake tool root\\tools\\provision_portal.py", without_id)
        self.assertIn("--serial \"192.0.2.1:5555\"", without_id)
        self.assertNotIn("google.com/android/find", without_id)
        self.assertNotIn("BOX:   37e5cf893c8f714c", without_id)
        self.assertNotIn("OPENED: http", without_id)

        other_route = run("''", "''", "$false", route="ghostlock")
        self.assertIn(
            "BOX:   https://www.google.com/android/uncertified", other_route
        )
        self.assertIn("open it once so Google Services writes the ID", other_route)
        self.assertNotIn("Re-run OpenPortal", other_route)
        self.assertNotIn("gsf_id.py", other_route)
        self.assertNotIn("provision_portal.py", other_route)

        copied = run(
            "''",
            "''",
            "$true",
            copied_hex="'37e5cf893c8f714c'",
            copied_decimal="'4027853630086279500'",
        )
        self.assertIn("ASK-COPY screen-removed=True", copied)
        self.assertIn("BOX:   37e5cf893c8f714c", copied)

    def test_the_registration_text_does_not_point_at_googles_device_list(
        self,
    ) -> None:
        # Google's device list does not display the ID, so neither the launcher nor
        # the readme may send the user there for it.
        for path, name in (
            (ROOT.parent / "OpenPortal.ps1", "the launcher"),
            (ROOT.parent / "Readme.md", "the readme"),
        ):
            with self.subTest(name=name):
                if not path.is_file():
                    self.skipTest(f"{name} is not here")
                self.assertNotIn(
                    "google.com/android/find",
                    path.read_text(encoding="utf-8"),
                    str(path),
                )

    def test_the_id_reader_never_fetches_python_after_the_run(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        body = re.search(
            r"function Get-PortalGsfId \{(.*?)^\}",
            path.read_text(encoding="utf-8"),
            re.S | re.M,
        )
        if not body:
            self.fail("the launcher has no ID reader")
        self.assertNotIn("Ensure-Python", body.group(1))

    def test_the_launcher_asks_for_the_id_copy_only_on_the_core_pattern_route(
        self,
    ) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        self.assertIn("function Get-PortalRootRoute", text)
        # The copy action is refused on the other route, so it is asked for only
        # when the device reports the core-pattern route.
        guarded = re.findall(
            r'if \(\(Get-PortalRootRoute\) -eq "corepattern"\)[^\n]*--gsf-id-dump',
            text,
        )
        self.assertEqual(len(guarded), 2, text.count("--gsf-id-dump"))

    def test_the_play_protect_state_is_declared_at_the_top(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        head = text[: text.index("function Assert-RebuildToolchain")]
        for name in ("$script:PortalRootRoute", "$script:GsfIdCopyAsked"):
            self.assertIn(name + " =", head)

    def test_the_root_route_query_gives_the_provisioner_a_log_dir(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        body = re.search(
            r"function Get-PortalRootRoute \{(.*?)^\}", text, re.S | re.M
        )
        if not body:
            self.fail("the launcher has no root route query")
        self.assertIn("--print-root-route", body.group(1))
        self.assertIn("--log-dir", body.group(1))

    def test_the_closing_box_follows_the_phases_that_can_copy_the_id(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        tail = text[text.index("PORTAL_PROVISION_OK"):]
        self.assertIn("Show-PlayProtectRegistration", tail)
        self.assertIn("@(2, 3, 5) -contains", tail)
        self.assertNotIn("if ($ran -contains 2)", tail)

    def run_id_copy_question(
        self,
        *,
        copy: bool = False,
        route: str = "corepattern",
        answer: bool = True,
        code: int = 0,
        asked: bool = False,
    ) -> tuple[str, str, list[str]]:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        body = re.search(
            r"function Ask-PortalGsfIdCopy \{(.*?)^\}",
            path.read_text(encoding="utf-8"),
            re.S | re.M,
        )
        if not body:
            self.fail("the launcher has no ID copy question")
        root = str(ROOT).replace("'", "''")
        harness = r"""
$script:Log = New-Object System.Collections.Generic.List[string]
$script:Copy = __COPY__
$script:Route = '__ROUTE__'
$script:Answer = __ANSWER__
$script:Code = __CODE__
$script:GsfIdCopyAsked = __ASKED__
$script:PythonExe = 'C:\fake\python.exe'
$script:LogDir = 'C:\fake\log'
$script:Serial = '192.0.2.1:5555'
$script:SetupScreenLive = $true
$script:SetupScreenPackage = 'dev.portal.setupscreen'
$Attempts = 12
$ToolRoot = '__TOOLROOT__'
function Test-PortalGsfIdCopy { return $script:Copy }
function Get-PortalRootRoute { return $script:Route }
function Get-PythonPath { return 'C:\fake\python.exe' }
function Read-YesNo {
    param([Parameter(Mandatory)][string]$Prompt, [Parameter(Mandatory)][string]$Invalid)
    $script:Log.Add('PROMPT: ' + $Prompt)
    $script:Log.Add('INVALID: ' + $Invalid)
    return $script:Answer
}
function Write-Notice { param([string]$m) $script:Log.Add('NOTICE: ' + $m) }
function Invoke-Provisioner {
    param([string[]]$PyArgs, [string]$LogDir)
    $script:Log.Add('RUN: ' + ($PyArgs -join ' '))
    return [pscustomobject]@{ Code = $script:Code; Error = 'boom' }
}
function Ask-PortalGsfIdCopy {__BODY__
}
$first = Ask-PortalGsfIdCopy
'RESULT: ' + $(if ($null -eq $first) { 'null' } else { "$first" })
$second = Ask-PortalGsfIdCopy
'RESULT2: ' + $(if ($null -eq $second) { 'null' } else { "$second" })
foreach ($line in $script:Log) { 'LOG: ' + $line }
"""
        script = (
            harness.replace("__BODY__", body.group(1))
            .replace("__COPY__", "$true" if copy else "$false")
            .replace("__ROUTE__", route)
            .replace("__ANSWER__", "$true" if answer else "$false")
            .replace("__CODE__", str(code))
            .replace("__ASKED__", "$true" if asked else "$false")
            .replace("__TOOLROOT__", root)
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = result.stdout.splitlines()
        first = next(
            (
                line[len("RESULT: ") :]
                for line in lines
                if line.startswith("RESULT: ")
            ),
            None,
        )
        second = next(
            (
                line[len("RESULT2: ") :]
                for line in lines
                if line.startswith("RESULT2: ")
            ),
            None,
        )
        log = [
            line[len("LOG: ") :]
            for line in lines
            if line.startswith("LOG: ")
        ]
        return first, second, log

    def test_the_id_copy_question_matches_the_agreed_wording(self) -> None:
        _, _, log = self.run_id_copy_question(answer=True)
        prompts = [
            line[len("PROMPT: ") :]
            for line in log
            if line.startswith("PROMPT: ")
        ]
        self.assertEqual(
            prompts,
            [
                "You will need to register the device with Google in order for the "
                "Play Store to continue to work long term.  The step that copies "
                "the ID needed for this was skipped, either because you chose to "
                "skip it or because the work it does was already completed in a "
                "previous run.  We can run the process to extract the ID now, if "
                "you'd like.  The device will need to run the exploit, which "
                "reboots it (possibly more than once); the ID will be provided "
                "afterwards.  If you don't want to do this now, you can re-run "
                "OpenPortal at any time to get the ID.  Would you like to run the "
                "exploit to get the ID now? [Y] [N]",
            ],
        )
        self.assertIn(
            "INVALID: Invalid key, please type [Y] to run the exploit and get the "
            "ID now or [N] to skip it.",
            log,
        )

    def test_the_id_copy_question_is_asked_once_per_run(self) -> None:
        first, second, log = self.run_id_copy_question(answer=True)
        self.assertEqual(first, "True")
        self.assertEqual(second, "null")
        self.assertEqual(
            sum(1 for line in log if line.startswith("PROMPT: ")), 1
        )
        self.assertEqual(sum(1 for line in log if line.startswith("RUN: ")), 1)

    def test_the_id_copy_question_is_skipped_when_it_is_not_needed(self) -> None:
        for label, options in (
            ("a copy exists", {"copy": True}),
            ("the route cannot copy", {"route": "ghostlock"}),
            ("it was already asked", {"asked": True}),
        ):
            with self.subTest(label=label):
                first, _, log = self.run_id_copy_question(**options)
                self.assertEqual(first, "null")
                self.assertFalse(
                    [line for line in log if line.startswith("PROMPT: ")]
                )
                self.assertFalse(
                    [line for line in log if line.startswith("RUN: ")]
                )

    def test_declining_the_id_copy_returns_false_without_running(self) -> None:
        first, second, log = self.run_id_copy_question(answer=False)
        self.assertEqual(first, "False")
        self.assertEqual(second, "null")
        self.assertEqual(
            sum(1 for line in log if line.startswith("PROMPT: ")), 1
        )
        self.assertFalse([line for line in log if line.startswith("RUN: ")])

    def test_agreeing_to_the_id_copy_runs_the_dump_only_exploit(self) -> None:
        first, _, log = self.run_id_copy_question(answer=True)
        self.assertEqual(first, "True")
        runs = [line[len("RUN: ") :] for line in log if line.startswith("RUN: ")]
        self.assertEqual(len(runs), 1)
        self.assertIn("--gsf-id-dump", runs[0])
        self.assertIn("--skip-build", runs[0])
        self.assertIn("--serial 192.0.2.1:5555", runs[0])
        self.assertIn("--screen-package dev.portal.setupscreen", runs[0])

    def test_a_failed_id_copy_run_is_reported(self) -> None:
        _, _, log = self.run_id_copy_question(answer=True, code=1)
        notices = [
            line[len("NOTICE: ") :]
            for line in log
            if line.startswith("NOTICE: ")
        ]
        self.assertTrue(
            any("did not finish" in notice for notice in notices), notices
        )

    def test_a_run_that_makes_no_copy_says_so(self) -> None:
        _, _, log = self.run_id_copy_question(answer=True)
        notices = [
            line[len("NOTICE: ") :]
            for line in log
            if line.startswith("NOTICE: ")
        ]
        self.assertTrue(
            any("not there to copy yet" in notice for notice in notices),
            notices,
        )

    def test_declining_the_id_copy_prints_the_page_and_the_command(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        body = re.search(
            r"function Show-PortalGsfIdByHand \{(.*?)^\}", text, re.S | re.M
        )
        command = re.search(
            r"function Get-PortalGsfIdCommand \{(.*?)^\}", text, re.S | re.M
        )
        if not body or not command:
            self.fail("the launcher has no by-hand message or ID command")
        harness = r"""
$script:PlayProtectUrl = 'https://www.google.com/android/uncertified'
$script:Log = New-Object System.Collections.Generic.List[string]
$script:PythonExe = 'C:\fake\resolved-python.exe'
$script:Serial = ''
$ToolRoot = 'C:\fake tool root'
function Get-PythonPath { return 'C:\fake\resolved-python.exe' }
function Get-AdbPath { return 'C:\fake\adb.exe' }
function Write-Notice { param([string]$m) $script:Log.Add('NOTICE: ' + $m) }
function Write-Host { param([string]$m) $script:Log.Add('HOST: ' + $m) }
function Get-PortalGsfIdCommand {__COMMAND__
}
function Show-PortalGsfIdByHand {__BODY__
}
Show-PortalGsfIdByHand
foreach ($line in $script:Log) { 'LOG: ' + $line }
"""
        script = self.screen_harness(
            harness.replace("__BODY__", body.group(1)).replace(
                "__COMMAND__", command.group(1)
            )
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            "https://www.google.com/android/uncertified", result.stdout
        )
        self.assertIn("resolved-python.exe", result.stdout)
        self.assertIn("gsf_id.py", result.stdout)
        self.assertIn("C:\\fake tool root\\tools\\provision_portal.py", result.stdout)
        self.assertIn("--serial \"<the Portal's serial>\"", result.stdout)

    def test_the_skipped_id_copy_points_ask_before_copying(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        for name in ("Invoke-Phase3", "Invoke-Phase5"):
            body = re.search(
                r"function " + name + r" \{(.*?)^\}", text, re.S | re.M
            )
            if not body:
                self.fail(f"the launcher has no {name}")
            self.assertIn("Ask-PortalGsfIdCopy", body.group(1))
            self.assertIn("Show-PortalGsfIdByHand", body.group(1))

    def test_the_id_reader_prints_the_hexadecimal_form_and_the_decimal_one(
        self,
    ) -> None:
        # Google's page asks for the ID in hexadecimal; the database holds it in
        # decimal. The reader has to hand over both forms.
        reader = ROOT.parent / "tools/gsf_id.py"
        if not reader.is_file():
            self.skipTest("the launcher's ID reader is not here")
        hexadecimal = "37e5cf893c8f714c"
        decimal = "4027853630086279500"
        cases = (
            ("stored in decimal", decimal, (hexadecimal, decimal)),
            ("stored in hexadecimal", hexadecimal, (hexadecimal, decimal)),
            (
                "stored as 16 hexadecimal digits without letters",
                "0000000012345678",
                ("0000000012345678", "305419896"),
            ),
            ("a short value is padded", "1234", ("00000000000004d2", "1234")),
            (
                "a negative signed value is printed unsigned",
                "-1",
                ("ffffffffffffffff", "18446744073709551615"),
            ),
        )
        for label, stored, expected in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as temporary:
                    database = pathlib.Path(temporary) / "gservices.db"
                    connection = sqlite3.connect(database)
                    try:
                        connection.execute(
                            "create table main (name text primary key, value text)"
                        )
                        connection.execute(
                            "insert into main values ('android_id', ?)",
                            (stored,),
                        )
                        connection.commit()
                    finally:
                        connection.close()
                    result = subprocess.run(
                        [sys.executable, str(reader), str(database)],
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                self.assertEqual(
                    result.returncode, 0, result.stdout + result.stderr
                )
                self.assertEqual(
                    result.stdout.split(),
                    [f"hex={expected[0]}", f"decimal={expected[1]}"],
                )

        with tempfile.TemporaryDirectory() as temporary:
            database = pathlib.Path(temporary) / "gservices.db"
            connection = sqlite3.connect(database)
            try:
                connection.execute(
                    "create table main (name text primary key, value text)"
                )
                connection.execute(
                    "insert into main values ('android_id', 'not a number')"
                )
                connection.commit()
            finally:
                connection.close()
            result = subprocess.run(
                [sys.executable, str(reader), str(database)],
                capture_output=True,
                text=True,
                timeout=60,
            )
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("hex=", result.stdout)

    def test_the_id_copy_counts_only_when_the_id_can_be_read(self) -> None:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        text = path.read_text(encoding="utf-8")
        getter = re.search(
            r"function Get-PortalGsfId \{(.*?)^\}", text, re.S | re.M
        )
        tester = re.search(
            r"function Test-PortalGsfIdCopy \{(.*?)^\}", text, re.S | re.M
        )
        if not getter or not tester:
            self.fail("the launcher has no ID reader or copy test")
        reader = ROOT.parent / "tools/gsf_id.py"
        if not reader.is_file():
            self.skipTest("the launcher's ID reader is not here")
        with tempfile.TemporaryDirectory() as temporary:
            fixtures = pathlib.Path(temporary)
            cases = {}
            for name, stored in (("valid", "4027853630086279500"), ("negative", "-1")):
                database = fixtures / f"{name}.db"
                connection = sqlite3.connect(database)
                try:
                    connection.execute(
                        "create table main (name text primary key, value text)"
                    )
                    connection.execute(
                        "insert into main values ('android_id', ?)", (stored,)
                    )
                    connection.commit()
                finally:
                    connection.close()
                cases[name] = database.name
            stale = fixtures / "stale.db"
            connection = sqlite3.connect(stale)
            try:
                connection.execute(
                    "create table main (name text primary key, value text)"
                )
                connection.commit()
            finally:
                connection.close()
            cases["stale"] = stale.name
            corrupt = fixtures / "corrupt.db"
            corrupt.write_bytes(b"not a sqlite database")
            cases["corrupt"] = corrupt.name
            harness = r"""
$script:Fixture = ''
$script:Fixtures = '__FIXTURES__'
$script:GsfDbRemote = '/data/local/tmp/portal-gsf-db'
$script:PythonExe = '__PYTHON__'
$script:Log = New-Object System.Collections.Generic.List[string]
$tools = Join-Path $PSScriptRoot 'tools'
New-Item -ItemType Directory -Force -Path $tools | Out-Null
Copy-Item -LiteralPath '__READER__' -Destination (Join-Path $tools 'gsf_id.py') -Force
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    if ($AdbArgs[0] -eq 'pull') {
        $remote = $AdbArgs[1]
        $local = $AdbArgs[2]
        $source = Join-Path $script:Fixtures $script:Fixture
        if ($remote -eq $script:GsfDbRemote -and (Test-Path -LiteralPath $source)) {
            Copy-Item -LiteralPath $source -Destination $local -Force
            return [pscustomobject]@{ Output = ''; Code = 0 }
        }
        return [pscustomobject]@{ Output = 'no such file'; Code = 1 }
    }
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
function Get-PortalGsfId {__GETTER__
}
function Test-PortalGsfIdCopy {__TESTER__
}
foreach ($name in @('valid', 'negative', 'stale', 'corrupt', 'missing')) {
    $script:Fixture = $name + '.db'
    "$name=" + (Test-PortalGsfIdCopy)
}
"""
            script = self.screen_harness(
                harness.replace("__GETTER__", getter.group(1))
                .replace("__TESTER__", tester.group(1))
                .replace("__FIXTURES__", str(fixtures).replace("'", "''"))
                .replace("__PYTHON__", sys.executable.replace("'", "''"))
                .replace("__READER__", str(reader).replace("'", "''"))
            )
            result = self.run_screen_powershell(script)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        answers = dict(
            line.split("=", 1)
            for line in result.stdout.splitlines()
            if re.match(r"^[a-z]+=(True|False)$", line)
        )
        self.assertEqual(
            answers,
            {
                "valid": "True",
                "negative": "True",
                "stale": "False",
                "corrupt": "False",
                "missing": "False",
            },
            result.stdout + result.stderr,
        )

    def phase2_script(self, *, installed_gms: str) -> str:
        path = ROOT.parent / "OpenPortal.ps1"
        if not path.is_file():
            self.skipTest("the OpenPortal launcher is not here")
        body = re.search(
            r"function Invoke-Phase2 \{(.*?)^\}",
            path.read_text(encoding="utf-8"),
            re.S | re.M,
        )
        if not body:
            self.fail("the launcher has no phase 2")
        harness = r"""
$script:Log = New-Object System.Collections.Generic.List[string]
$script:Installed = New-Object 'System.Collections.Generic.HashSet[string]'
$script:GmsVersion = '__GMS__'

function Write-Phase { param([string]$m) $script:Log.Add("PHASE: $m") }
function Write-Ok { param([string]$m) $script:Log.Add("OK: $m") }
function Write-Notice { param([string]$m) $script:Log.Add("NOTICE: $m") }
function Write-AdbRecoveryHint { }
function Resolve-Serial { }
function Wait-PortalReady { param([int]$TimeoutSeconds = 120) return $true }
function Disable-AppVerifier { }
function Enable-BatteryExemption { param([string]$Package) $script:Log.Add("EXEMPT: $Package") }
function Start-PortalGoogleApps { $script:Log.Add("GOOGLE-APPS") }
function Set-SetupScreenStep { param([int]$Phase, [string]$Key, [string]$State) }
function Test-PackageInstalled { param([string]$Package) return $script:Installed.Contains($Package) }
function Install-Apk { param([string]$Path, [string]$Package) $script:Log.Add("INSTALL: $Package") }
function Invoke-Adb { param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs) return '' }
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    if (($AdbArgs -join ' ') -match 'dumpsys package com\.google\.android\.gms') {
        return [pscustomobject]@{ Output = "versionName=$script:GmsVersion"; Code = 0 }
    }
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
function Get-NewestGms { param([string]$Directory) return $null }
function Get-NewestFile { param([string]$Directory, [string]$Filter) return $null }

$GmsApk = Join-Path $PSScriptRoot 'com.google.android.gms_26.44.32.apk'
$GsfApk = Join-Path $PSScriptRoot 'com.google.android.gsf_9.apk'
$GsfLoginApk = Join-Path $PSScriptRoot 'com.google.android.gsf.login_7.1.2.apk'
$VendingBundle = Join-Path $PSScriptRoot 'com.android.vending_53.apkm'
foreach ($file in @($GmsApk, $GsfApk, $GsfLoginApk, $VendingBundle)) { Set-Content -LiteralPath $file -Value 'x' }
foreach ($package in @('com.google.android.gsf','com.google.android.gsf.login','com.google.android.gms','com.android.vending')) { [void]$script:Installed.Add($package) }
function Invoke-Phase2 {__PHASE2__
}

try { Invoke-Phase2; 'RESULT: ok' } catch { 'RESULT: threw ' + $_.Exception.Message }
foreach ($line in $script:Log) { 'LOG: ' + $line }
"""
        return self.screen_harness(
            harness.replace("__PHASE2__", body.group(1)).replace(
                "__GMS__", installed_gms
            )
        )

    def test_phase_2_never_downgrades_a_newer_google_play_services(self) -> None:
        # Android refuses to install a package over a newer one, so a Portal whose
        # Google Play Services has updated itself must be left alone.
        cases = (
            ("26.44.32", False),
            ("26.45.10", False),
            ("26.43.01", True),
            ("", True),
        )
        for installed, expect_install in cases:
            with self.subTest(installed=installed):
                result = self.run_screen_powershell(
                    self.phase2_script(installed_gms=installed)
                )
                self.assertEqual(
                    result.returncode, 0, result.stdout + result.stderr
                )
                self.assertIn("RESULT: ok", result.stdout)
                if expect_install:
                    self.assertIn(
                        "INSTALL: com.google.android.gms", result.stdout
                    )
                else:
                    self.assertNotIn(
                        "INSTALL: com.google.android.gms", result.stdout
                    )

    def test_phase_2_exempts_google_play_services_from_battery_optimization(
        self,
    ) -> None:
        # A sideloaded Play Services is shut down in the background unless the
        # Portal exempts it, so Phase 2 has to ask for the exemption.
        result = self.run_screen_powershell(
            self.phase2_script(installed_gms="26.44.32")
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("RESULT: ok", result.stdout)
        self.assertIn("EXEMPT: com.google.android.gms", result.stdout)

    def test_phase_2_opens_the_play_store_even_when_it_was_already_installed(
        self,
    ) -> None:
        result = self.run_screen_powershell(
            self.phase2_script(installed_gms="26.44.32")
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("RESULT: ok", result.stdout)
        self.assertIn("GOOGLE-APPS", result.stdout)

    def test_the_skip_message_follows_what_the_portal_already_holds(self) -> None:
        cases = (
            ("absent", "can install Messenger from the Play Store any time"),
            ("known", "can install Messenger from the Play Store any time"),
            ("other", "the Play Store cannot install the genuine Messenger over it"),
            ("unreadable", "could not be read"),
        )
        for installed, expected in cases:
            with self.subTest(installed=installed):
                outcome, log, commands = self.run_phase5(
                    do_install=False, installed=installed
                )
                self.assertEqual(outcome, "ok")
                joined = " ".join(log)
                self.assertIn(expected, joined)
                # Declining the install asks nothing further and removes nothing.
                self.assertEqual(
                    sum(1 for entry in log if entry.startswith("ASK: ")), 1
                )
                self.assertFalse(
                    any("uninstall" in command for command in commands)
                )
                if installed == "unreadable":
                    # A signature that could not be read is not a promise that the
                    # Play Store can install over whatever is there.
                    self.assertNotIn(
                        "can install Messenger from the Play Store any time", joined
                    )

    def test_the_removal_question_only_follows_a_refused_signature(self) -> None:
        # An install failure that does not name the signatures throws, and the run
        # asks nothing beyond the first question.
        outcome, log, commands = self.run_phase5(
            do_install=True, installed="other", install_kinds=("fail-other",)
        )
        self.assertTrue(outcome.startswith("threw"), outcome)
        # The harness throws its own "unexpected question" error when a question is
        # asked with no answer left, so the throw has to name the install failure.
        self.assertIn("Messenger install failed", outcome)
        self.assertEqual(sum(1 for entry in log if entry.startswith("ASK: ")), 1)
        self.assertFalse(any("uninstall" in command for command in commands))

        # The signature failure is the only place the removal question appears.
        outcome, log, commands = self.run_phase5(
            do_install=True,
            remove_old=True,
            installed="other",
            install_kinds=("fail-sig", "ok"),
        )
        self.assertEqual(outcome, "ok")
        asks = [i for i, entry in enumerate(log) if entry.startswith("ASK: ")]
        self.assertEqual(len(asks), 2)
        refusals = [
            i for i, entry in enumerate(log) if "refused the install" in entry
        ]
        self.assertTrue(refusals)
        self.assertLess(refusals[-1], asks[1])

    def test_the_refused_install_asks_before_removing_the_old_copy(self) -> None:
        for parts in (1, 2):
            with self.subTest(parts=parts):
                outcome, log, commands = self.run_phase5(
                    do_install=True,
                    remove_old=True,
                    installed="other",
                    parts=parts,
                    install_kinds=("fail-sig", "ok"),
                )
                self.assertEqual(outcome, "ok")
                asks = [entry for entry in log if entry.startswith("ASK: ")]
                self.assertEqual(len(asks), 2)
                question = asks[1]
                self.assertIn("remove the installed Messenger", question)
                self.assertIn(
                    "signs you out of Messenger and clears its settings", question
                )
                self.assertIn("cannot go in while it is there", question)
                installs = [
                    i
                    for i, command in enumerate(commands)
                    if command.startswith("Q: install")
                ]
                self.assertEqual(len(installs), 2)
                removals = [
                    i
                    for i, command in enumerate(commands)
                    if "uninstall" in command
                ]
                self.assertEqual(len(removals), 1)
                self.assertIn(
                    "uninstall com.facebook.orca", commands[removals[0]]
                )
                self.assertLess(installs[0], removals[0])
                self.assertLess(removals[0], installs[1])
                self.assertIn(" -r ", commands[installs[0]])
                self.assertNotIn(" -r ", commands[installs[1]])

    def test_the_refused_install_never_removes_a_genuine_or_unreadable_copy(
        self,
    ) -> None:
        cases = (
            ("known", "other", "genuine Facebook-signed copy"),
            ("unreadable", "known", "could not identify"),
        )
        for installed, client, expected in cases:
            with self.subTest(installed=installed):
                outcome, log, commands = self.run_phase5(
                    do_install=True,
                    installed=installed,
                    client=client,
                    install_kinds=("fail-sig",),
                )
                self.assertTrue(outcome.startswith("threw"), outcome)
                self.assertIn(expected, outcome)
                self.assertEqual(
                    sum(1 for entry in log if entry.startswith("ASK: ")), 1
                )
                self.assertFalse(
                    any("uninstall" in command for command in commands)
                )

    def test_declining_the_removal_keeps_the_copy_and_marks_the_step(self) -> None:
        outcome, log, commands = self.run_phase5(
            do_install=True,
            remove_old=False,
            installed="other",
            install_kinds=("fail-sig",),
        )
        self.assertEqual(outcome, "ok")
        self.assertEqual(sum(1 for entry in log if entry.startswith("ASK: ")), 2)
        self.assertEqual(
            sum(1 for command in commands if command.startswith("Q: install")), 1
        )
        self.assertFalse(any("uninstall" in command for command in commands))
        joined = " ".join(log)
        self.assertIn("left as it is, with the patch applied", joined)
        self.assertIn(
            "Play Store cannot install the genuine Messenger over it", joined
        )
        self.assertIn("STEP: 5/install=skipped", log)

    def test_the_revert_puts_the_app_verifier_state_back(self) -> None:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        text = path.read_text(encoding="utf-8")
        getter = re.search(
            r"function Get-AppVerifierState \{(.*?)^\}", text, re.S | re.M
        )
        restorer = re.search(
            r"function Restore-AppVerifier \{(.*?)^\}", text, re.S | re.M
        )
        if not getter or not restorer:
            self.fail("the revert script has no app verifier functions")
        script = self.screen_harness(
            """
$script:Commands = New-Object System.Collections.Generic.List[string]
$script:VerifierEnable = '1'
$script:AdbVerify = 'null'
$script:PackageListed = $true
$script:PackageDisabled = $false
$script:ListCode = 0
function Get-PortalSetting {
    param([string]$Namespace, [string]$Name)
    if ($Name -eq 'package_verifier_enable') { return $script:VerifierEnable }
    if ($Name -eq 'verifier_verify_adb_installs') { return $script:AdbVerify }
    return 'null'
}
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $joined = $AdbArgs -join ' '
    $script:Commands.Add($joined)
    if ($joined -match 'pm list packages -u com\\.facebook\\.appverifier') {
        $out = if ($script:PackageListed) { 'package:com.facebook.appverifier' } else { '' }
        return [pscustomobject]@{ Output = $out; Code = $script:ListCode }
    }
    if ($joined -match 'pm list packages -d -u') {
        $out = if ($script:PackageDisabled) { 'package:com.facebook.appverifier' } else { '' }
        return [pscustomobject]@{ Output = $out; Code = 0 }
    }
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
function Get-AppVerifierState {"""
            + getter.group(1)
            + """
}
function Restore-AppVerifier {"""
            + restorer.group(1)
            + """
}
$state = Get-AppVerifierState
'STATE: ' + ($state | ConvertTo-Json -Compress)
Restore-AppVerifier -State $state
foreach ($command in $script:Commands) { 'CMD: ' + $command }
$script:Commands.Clear()
$script:VerifierEnable = '0'
$script:AdbVerify = '0'
$script:PackageDisabled = $true
$state = Get-AppVerifierState
'STATE2: ' + ($state | ConvertTo-Json -Compress)
Restore-AppVerifier -State $state
foreach ($command in $script:Commands) { 'CMD2: ' + $command }
$script:Commands.Clear()
$script:ListCode = 1
try { $null = Get-AppVerifierState; 'STATE3: read did not fail' } catch { 'STATE3: ' + $_.Exception.Message }
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        first = json.loads(re.search(r"^STATE: (.*)$", result.stdout, re.M).group(1))
        self.assertEqual(
            first,
            {
                "package_verifier_enable": "1",
                "verifier_verify_adb_installs": "null",
                "app_verifier_present": True,
                "app_verifier_disabled": False,
            },
        )
        commands = re.findall(r"^CMD: (.*)$", result.stdout, re.M)
        self.assertIn("shell settings put global package_verifier_enable 1", commands)
        self.assertIn("shell settings delete global verifier_verify_adb_installs", commands)
        self.assertIn("shell pm enable --user 0 com.facebook.appverifier", commands)
        second = json.loads(re.search(r"^STATE2: (.*)$", result.stdout, re.M).group(1))
        self.assertEqual(second["app_verifier_disabled"], True)
        commands = re.findall(r"^CMD2: (.*)$", result.stdout, re.M)
        self.assertIn("shell settings put global package_verifier_enable 0", commands)
        self.assertIn("shell settings put global verifier_verify_adb_installs 0", commands)
        self.assertIn("shell pm disable-user --user 0 com.facebook.appverifier", commands)
        failed = re.search(r"^STATE3: (.*)$", result.stdout, re.M)
        if not failed:
            self.fail("the harness printed no state for the failed read")
        self.assertIn("Could not read whether Meta's app verifier package is there", failed.group(1))

    def test_the_revert_reads_the_verifier_before_it_turns_it_off(self) -> None:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        text = path.read_text(encoding="utf-8")
        capture = text.index("$verifier = Get-AppVerifierState")
        self.assertLess(capture, text.index("Disable-AppVerifier", capture), str(path))
        self.assertIn("-Verifier $verifier", text, str(path))
        cleanup = re.search(r"function Invoke-Cleanup \{(.*?)^\}", text, re.S | re.M)
        if not cleanup:
            self.fail("the revert script has no cleanup")
        self.assertIn("Restore-AppVerifier", cleanup.group(1))
        self.assertIn('$saved.PSObject.Properties["verifier"]', cleanup.group(1))

    def test_the_revert_reads_the_verifier_state_before_the_setup_screen_can_change_it(
        self,
    ) -> None:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        text = path.read_text(encoding="utf-8")
        self.assertEqual(
            text.count("$verifier = Get-AppVerifierState"), 1, str(path)
        )
        capture = text.index("$verifier = Get-AppVerifierState")
        screen = re.search(r"^[ \t]*Start-SetupScreen[ \t]*$", text, re.M)
        if not screen:
            self.fail("the revert script never puts the setup screen up")
        self.assertLess(capture, screen.start(), str(path))
        # The state read here is the one the snapshot holds and the end of the
        # run puts back, so it must not be re-read once anything has changed it.
        self.assertIn("-Verifier $verifier", text, str(path))
        self.assertIn("$script:VerifierBefore = $verifier", text, str(path))

    def test_the_revert_refuses_a_failed_read_of_the_verifier_package_state(self) -> None:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        text = path.read_text(encoding="utf-8")
        getter = re.search(
            r"function Get-AppVerifierState \{(.*?)^\}", text, re.S | re.M
        )
        if not getter:
            self.fail("the revert script has no app verifier state function")
        script = self.screen_harness(
            """
$script:DisabledListCode = 1
function Get-PortalSetting {
    param([string]$Namespace, [string]$Name)
    if ($Name -eq 'package_verifier_enable') { return '0' }
    if ($Name -eq 'verifier_verify_adb_installs') { return '0' }
    return 'null'
}
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $joined = $AdbArgs -join ' '
    if ($joined -match 'pm list packages -u com\\.facebook\\.appverifier') {
        return [pscustomobject]@{ Output = 'package:com.facebook.appverifier'; Code = 0 }
    }
    if ($joined -match 'pm list packages -d -u') {
        return [pscustomobject]@{ Output = ''; Code = $script:DisabledListCode }
    }
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
function Get-AppVerifierState {"""
            + getter.group(1)
            + """
}
try {
    $state = Get-AppVerifierState
    'RESULT: ' + ($state | ConvertTo-Json -Compress)
} catch {
    'RESULT: ' + $_.Exception.Message
}
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        answer = re.search(r"^RESULT: (.*)$", result.stdout, re.M)
        if not answer:
            self.fail("the harness printed no result")
        self.assertIn(
            "Could not read whether Meta's app verifier package is disabled",
            answer.group(1),
        )

    def test_the_revert_does_not_pass_off_the_old_snapshot_verifier_state(self) -> None:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        text = path.read_text(encoding="utf-8")
        cleanup = re.search(r"function Invoke-Cleanup \{(.*?)^\}", text, re.S | re.M)
        if not cleanup:
            self.fail("the revert script has no cleanup")
        script = self.screen_harness(
            """
$script:Commands = New-Object System.Collections.Generic.List[string]
$script:Restored = $null
function Read-SessionState { return $script:SavedState }
function Mark-SessionStateRestored { }
function Restore-AppVerifier { param($State) $script:Restored = $State }
function Stop-OtaServerProcess { }
function Stop-Guard { }
function Wait-GuardTunnelGone { param([int]$TimeoutSeconds = 60) return 'gone' }
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $script:Commands.Add(($AdbArgs -join ' '))
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
function Invoke-Cleanup {"""
            + cleanup.group(1)
            + """
}
$script:VerifierBefore = [pscustomobject]@{
    package_verifier_enable = '0'; verifier_verify_adb_installs = '0'
    app_verifier_present = $true; app_verifier_disabled = $true
}
$script:SavedState = [pscustomobject]@{
    schema = 2; mode = 'off'; specifier = 'null'; always_on_vpn_app = ''; restored = $false
}
$script:CleanedUp = $false
$script:GuardStarted = $false
$script:SessionStateInUse = $true
$script:AlwaysOnVpnSet = $false
$script:AlwaysOnVpnBefore = ''
$script:ServerProcess = $null
Invoke-Cleanup
if ($null -eq $script:Restored) { 'OLD-RESTORED: none' } else { 'OLD-RESTORED: ' + ($script:Restored | ConvertTo-Json -Compress) }
foreach ($command in $script:Commands) { 'OLD-CMD: ' + $command }
$script:Commands.Clear()
$script:Restored = $null
$script:CleanedUp = $false
$script:SavedState = [pscustomobject]@{
    schema = 3; mode = 'off'; specifier = 'null'; always_on_vpn_app = ''
    verifier = [pscustomobject]@{
        package_verifier_enable = '1'; verifier_verify_adb_installs = 'null'
        app_verifier_present = $true; app_verifier_disabled = $false
    }
    restored = $false
}
Invoke-Cleanup
if ($null -eq $script:Restored) { 'NEW-RESTORED: none' } else { 'NEW-RESTORED: ' + ($script:Restored | ConvertTo-Json -Compress) }
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        old_restored = re.search(r"^OLD-RESTORED: (.*)$", result.stdout, re.M)
        if not old_restored:
            self.fail("the harness printed no result for the old snapshot")
        self.assertEqual(
            json.loads(old_restored.group(1)),
            {
                "package_verifier_enable": "0",
                "verifier_verify_adb_installs": "0",
                "app_verifier_present": True,
                "app_verifier_disabled": True,
            },
        )
        self.assertEqual(
            result.stdout.count("do not include the app verification state"), 1
        )
        old_commands = re.findall(r"^OLD-CMD: (.*)$", result.stdout, re.M)
        self.assertIn("shell settings put global private_dns_mode off", old_commands)
        self.assertIn("shell settings delete secure always_on_vpn_app", old_commands)
        restored = json.loads(
            re.search(r"^NEW-RESTORED: (.*)$", result.stdout, re.M).group(1)
        )
        self.assertEqual(
            restored,
            {
                "package_verifier_enable": "1",
                "verifier_verify_adb_installs": "null",
                "app_verifier_present": True,
                "app_verifier_disabled": False,
            },
        )

    def test_the_revert_puts_back_the_verifier_state_it_found_when_the_snapshot_has_none(
        self,
    ) -> None:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        text = path.read_text(encoding="utf-8")
        cleanup = re.search(r"function Invoke-Cleanup \{(.*?)^\}", text, re.S | re.M)
        if not cleanup:
            self.fail("the revert script has no cleanup")
        script = self.screen_harness(
            """
$script:Commands = New-Object System.Collections.Generic.List[string]
$script:Restored = $null
function Read-SessionState { return $script:SavedState }
function Mark-SessionStateRestored { }
function Restore-AppVerifier { param($State) $script:Restored = $State }
function Stop-OtaServerProcess { }
function Stop-Guard { }
function Wait-GuardTunnelGone { param([int]$TimeoutSeconds = 60) return 'gone' }
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $script:Commands.Add(($AdbArgs -join ' '))
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
function Invoke-Cleanup {"""
            + cleanup.group(1)
            + """
}
$script:VerifierBefore = [pscustomobject]@{
    package_verifier_enable = '1'; verifier_verify_adb_installs = 'null'
    app_verifier_present = $true; app_verifier_disabled = $false
}
$script:SavedState = [pscustomobject]@{
    schema = 2; mode = 'off'; specifier = 'null'; always_on_vpn_app = ''; restored = $false
}
$script:CleanedUp = $false
$script:GuardStarted = $false
$script:SessionStateInUse = $true
$script:AlwaysOnVpnSet = $false
$script:AlwaysOnVpnBefore = ''
$script:ServerProcess = $null
Invoke-Cleanup
if ($null -eq $script:Restored) { 'FOUND-RESTORED: none' } else { 'FOUND-RESTORED: ' + ($script:Restored | ConvertTo-Json -Compress) }
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        restored = re.search(r"^FOUND-RESTORED: (.*)$", result.stdout, re.M)
        if not restored:
            self.fail("the harness printed no result for the state the run found")
        self.assertEqual(
            json.loads(restored.group(1)),
            {
                "package_verifier_enable": "1",
                "verifier_verify_adb_installs": "null",
                "app_verifier_present": True,
                "app_verifier_disabled": False,
            },
        )
        self.assertIn("The state this run found is put back instead", result.stdout)

    def test_the_revert_tells_a_portal_that_did_not_restart_what_to_do(self) -> None:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        text = path.read_text(encoding="utf-8")
        ready = text.index("$outcome = Restart-Portal")
        back = text.index('if ($outcome -eq "back") {', ready)
        gone = text.index('if ($outcome -ne "restarted") {', back)
        branch = text[back:gone]
        self.assertIn("Restart the Portal by hand", branch, str(path))
        self.assertIn("$script:FirmwareWord", branch, str(path))
        self.assertNotIn("Write-AdbRecoveryHint", branch, str(path))
        gone_branch = text[gone : text.index("Wait-PortalReady -TimeoutSeconds 180", gone)]
        self.assertIn("Write-AdbRecoveryHint", gone_branch, str(path))

    def test_disable_app_verifier_leaves_a_portal_without_the_package_alone(
        self,
    ) -> None:
        script = self.screen_harness(
            """
$script:Commands = New-Object System.Collections.Generic.List[string]
$script:PackageListed = $false
$script:PackageDisabled = $false
function Invoke-Adb {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $script:Commands.Add(($AdbArgs -join ' '))
}
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $joined = $AdbArgs -join ' '
    $script:Commands.Add($joined)
    if ($joined -match 'pm list packages -u com\\.facebook\\.appverifier') {
        $out = if ($script:PackageListed) { 'package:com.facebook.appverifier' } else { '' }
        return [pscustomobject]@{ Output = $out; Code = 0 }
    }
    if ($joined -match 'pm list packages -d -u') {
        $out = if ($script:PackageDisabled) { 'package:com.facebook.appverifier' } else { '' }
        return [pscustomobject]@{ Output = $out; Code = 0 }
    }
    return [pscustomobject]@{ Output = '0'; Code = 0 }
}
Disable-AppVerifier
foreach ($command in $script:Commands) { 'ABSENT: ' + $command }
$script:Commands.Clear()
$script:PackageListed = $true
$script:PackageDisabled = $true
Disable-AppVerifier
foreach ($command in $script:Commands) { 'DISABLED: ' + $command }
$script:Commands.Clear()
$script:PackageDisabled = $false
Disable-AppVerifier
foreach ($command in $script:Commands) { 'ENABLED: ' + $command }
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        absent = re.findall(r"^ABSENT: (.*)$", result.stdout, re.M)
        self.assertTrue(absent, result.stdout)
        self.assertFalse(
            [command for command in absent if "disable-user" in command], absent
        )
        already_disabled = re.findall(r"^DISABLED: (.*)$", result.stdout, re.M)
        self.assertFalse(
            [command for command in already_disabled if "disable-user" in command],
            already_disabled,
        )
        enabled = re.findall(r"^ENABLED: (.*)$", result.stdout, re.M)
        self.assertIn(
            "shell pm disable-user --user 0 com.facebook.appverifier", enabled
        )

    def test_disable_app_verifier_refuses_a_failed_presence_read(self) -> None:
        script = self.screen_harness(
            """
$script:Commands = New-Object System.Collections.Generic.List[string]
function Invoke-Adb {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $script:Commands.Add(($AdbArgs -join ' '))
}
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $joined = $AdbArgs -join ' '
    $script:Commands.Add($joined)
    if ($joined -match 'pm list packages -u com\\.facebook\\.appverifier') {
        return [pscustomobject]@{ Output = 'error: device offline'; Code = 1 }
    }
    return [pscustomobject]@{ Output = '0'; Code = 0 }
}
try {
    Disable-AppVerifier
    'RESULT: returned'
} catch {
    'RESULT: ' + $_.Exception.Message
}
foreach ($command in $script:Commands) { 'CMD: ' + $command }
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        answer = re.search(r"^RESULT: (.*)$", result.stdout, re.M)
        if not answer:
            self.fail("the harness printed no result")
        self.assertIn(
            "Could not read whether Meta's app verifier package is there",
            answer.group(1),
        )
        commands = re.findall(r"^CMD: (.*)$", result.stdout, re.M)
        self.assertFalse(
            [command for command in commands if "disable-user" in command], commands
        )

    def test_disable_app_verifier_refuses_a_failed_disabled_list_read(self) -> None:
        script = self.screen_harness(
            """
$script:Commands = New-Object System.Collections.Generic.List[string]
function Invoke-Adb {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $script:Commands.Add(($AdbArgs -join ' '))
}
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $joined = $AdbArgs -join ' '
    $script:Commands.Add($joined)
    if ($joined -match 'pm list packages -u com\\.facebook\\.appverifier') {
        return [pscustomobject]@{ Output = 'package:com.facebook.appverifier'; Code = 0 }
    }
    if ($joined -match 'pm list packages -d -u') {
        return [pscustomobject]@{ Output = 'error: device offline'; Code = 1 }
    }
    return [pscustomobject]@{ Output = '0'; Code = 0 }
}
try {
    Disable-AppVerifier
    'RESULT: returned'
} catch {
    'RESULT: ' + $_.Exception.Message
}
foreach ($command in $script:Commands) { 'CMD: ' + $command }
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        answer = re.search(r"^RESULT: (.*)$", result.stdout, re.M)
        if not answer:
            self.fail("the harness printed no result")
        self.assertIn(
            "Could not read whether Meta's app verifier package is disabled",
            answer.group(1),
        )
        commands = re.findall(r"^CMD: (.*)$", result.stdout, re.M)
        self.assertFalse(
            [command for command in commands if "disable-user" in command], commands
        )

    def test_the_verifier_package_read_is_shared_with_the_revert_script(self) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        revert = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not tools.is_file() or not revert.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        self.assertIn(
            "function Get-AppVerifierPackageState",
            tools.read_text(encoding="utf-8"),
        )
        getter = re.search(
            r"function Get-AppVerifierState \{(.*?)^\}",
            revert.read_text(encoding="utf-8"),
            re.S | re.M,
        )
        if not getter:
            self.fail("the revert script has no app verifier state function")
        self.assertIn("Get-AppVerifierPackageState", getter.group(1))
        self.assertNotIn("pm list packages", getter.group(1))

    def test_the_cleanup_says_which_run_the_restored_settings_came_from(self) -> None:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        text = path.read_text(encoding="utf-8")
        cleanup = re.search(r"function Invoke-Cleanup \{(.*?)^\}", text, re.S | re.M)
        if not cleanup:
            self.fail("the revert script has no cleanup")
        script = self.screen_harness(
            """
$script:Commands = New-Object System.Collections.Generic.List[string]
$script:Restored = $null
function Read-SessionState { return $script:SavedState }
function Mark-SessionStateRestored { }
function Restore-AppVerifier { param($State) $script:Restored = $State }
function Stop-OtaServerProcess { }
function Stop-Guard { }
function Wait-GuardTunnelGone { param([int]$TimeoutSeconds = 60) return 'gone' }
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $script:Commands.Add(($AdbArgs -join ' '))
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
function Invoke-Cleanup {"""
            + cleanup.group(1)
            + """
}
$script:SavedState = [pscustomobject]@{
    schema = 3; mode = 'null'; specifier = 'null'; always_on_vpn_app = ''
    verifier = [pscustomobject]@{
        package_verifier_enable = '1'; verifier_verify_adb_installs = 'null'
        app_verifier_present = $true; app_verifier_disabled = $false
    }
    restored = $false
}
$script:VerifierBefore = [pscustomobject]@{
    package_verifier_enable = '0'; verifier_verify_adb_installs = '0'
    app_verifier_present = $false; app_verifier_disabled = $false
}
$script:GuardStarted = $false
$script:SessionStateInUse = $true
$script:AlwaysOnVpnSet = $false
$script:AlwaysOnVpnBefore = ''
$script:ServerProcess = $null
'MARKER-EARLIER'
$script:CleanedUp = $false
$script:SessionStateFromEarlierRun = $true
Invoke-Cleanup
'MARKER-THIS-RUN'
$script:CleanedUp = $false
$script:SessionStateFromEarlierRun = $false
Invoke-Cleanup
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        earlier, _, this_run = result.stdout.partition("MARKER-THIS-RUN")
        self.assertIn("MARKER-EARLIER", earlier)
        earlier = earlier.split("MARKER-EARLIER", 1)[1]
        self.assertIn(
            "The Portal's Private DNS setting is back the way an earlier run found it.",
            earlier,
        )
        self.assertIn(
            "The Portal's always-on VPN setting is back the way an earlier run found it.",
            earlier,
        )
        self.assertIn(
            "The Portal's app verification settings are back the way an earlier run found them.",
            earlier,
        )
        self.assertIn(
            "Removing the Portal's Private DNS setting (an earlier run found it not set).",
            earlier,
        )
        self.assertNotIn("this run found", earlier)
        self.assertIn(
            "The Portal's Private DNS setting is back the way this run found it.",
            this_run,
        )
        self.assertIn(
            "The Portal's always-on VPN setting is back the way this run found it.",
            this_run,
        )
        self.assertIn(
            "The Portal's app verification settings are back the way this run found them.",
            this_run,
        )
        self.assertIn(
            "Removing the Portal's Private DNS setting (this run found it not set).",
            this_run,
        )
        self.assertNotIn("an earlier run found", this_run)

    def test_the_revert_puts_the_dns_setting_back_from_what_the_run_found(self) -> None:
        path = ROOT.parent / "ota-server/Revert-PortalFirmware.ps1"
        if not path.is_file():
            self.skipTest("the OTA revert script is not part of this checkout")
        text = path.read_text(encoding="utf-8")
        cleanup = re.search(r"function Invoke-Cleanup \{(.*?)^\}", text, re.S | re.M)
        if not cleanup:
            self.fail("the revert script has no cleanup")
        script = self.screen_harness(
            """
$script:Commands = New-Object System.Collections.Generic.List[string]
function Read-SessionState { return $null }
function Mark-SessionStateRestored { }
function Restore-AppVerifier { param($State) }
function Stop-OtaServerProcess { }
function Stop-Guard { }
function Wait-GuardTunnelGone { param([int]$TimeoutSeconds = 60) return 'gone' }
function Invoke-AdbQuiet {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$AdbArgs)
    $script:Commands.Add(($AdbArgs -join ' '))
    return [pscustomobject]@{ Output = ''; Code = 0 }
}
function Invoke-Cleanup {"""
            + cleanup.group(1)
            + """
}
$script:GuardStarted = $false
$script:SessionStateInUse = $true
$script:SessionStateFromEarlierRun = $false
$script:AlwaysOnVpnSet = $false
$script:AlwaysOnVpnBefore = ''
$script:VerifierBefore = $null
$script:ServerProcess = $null
$script:DnsModeBefore = 'hostname'
$script:DnsSet = $true
$script:CleanedUp = $false
'MARKER-FOUND'
Invoke-Cleanup
foreach ($command in $script:Commands) { 'FOUND-CMD: ' + $command }
$script:Commands.Clear()
$script:DnsModeBefore = 'null'
$script:CleanedUp = $false
'MARKER-UNSET'
Invoke-Cleanup
foreach ($command in $script:Commands) { 'UNSET-CMD: ' + $command }
$script:Commands.Clear()
$script:DnsModeBefore = $null
$script:DnsSet = $false
$script:CleanedUp = $false
'MARKER-UNCHANGED'
Invoke-Cleanup
foreach ($command in $script:Commands) { 'UNCHANGED-CMD: ' + $command }
"""
        )
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        found, _, rest = result.stdout.partition("MARKER-UNSET")
        unset, _, unchanged = rest.partition("MARKER-UNCHANGED")
        self.assertIn(
            "FOUND-CMD: shell settings put global private_dns_mode hostname", found
        )
        self.assertIn("Private DNS is back to 'hostname'.", found)
        self.assertIn("UNSET-CMD: shell settings delete global private_dns_mode", unset)
        self.assertIn(
            "Removing the Portal's Private DNS setting (this run found it not set).",
            unset,
        )
        self.assertIn(
            "The Portal's Private DNS setting is back the way this run found it.",
            unset,
        )
        self.assertNotIn("private_dns", unchanged)

    def test_the_revert_download_percent_ignores_a_look_at_the_end_of_the_file(
        self,
    ) -> None:
        script = self.ota_watch_script([
            "MITM GET /old-ota.zip sni=portalupdates.facebook.com alpn=http/1.1 range=bytes=990-999",
            "SENT old-ota.zip 1000/1000 (100%)",
            "SERVED old-ota.zip 990-999 (10 bytes)",
        ])
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        progress = re.findall(r"^PROGRESS: (.*)$", result.stdout, re.M)
        steps = re.findall(r"^STEP: (.*)$", result.stdout, re.M)
        self.assertFalse([text for text in progress if "100%" in text], progress)
        self.assertFalse([step for step in steps if "download=done" in step], steps)
        self.assertFalse([step for step in steps if "install=active" in step], steps)

    def test_the_revert_download_percent_recovers_after_a_look_at_the_file(
        self,
    ) -> None:
        script = self.ota_watch_script([
            "MITM GET /old-ota.zip sni=portalupdates.facebook.com alpn=http/1.1 range=bytes=990-999",
            "SENT old-ota.zip 1000/1000 (100%)",
            "SERVED old-ota.zip 990-999 (10 bytes)",
            "MITM GET /old-ota.zip sni=portalupdates.facebook.com alpn=http/1.1 range=None",
            "SENT old-ota.zip 250/1000 (25%)",
            "SENT old-ota.zip 1000/1000 (100%)",
            "SERVED old-ota.zip 0-999 (1000 bytes)",
        ])
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        progress = re.findall(r"^PROGRESS: (.*)$", result.stdout, re.M)
        steps = re.findall(r"^STEP: (.*)$", result.stdout, re.M)
        self.assertIn("Firmware download: 25%", progress)
        self.assertIn("Firmware download: 100%", progress)
        self.assertIn("7/download=done", steps)
        self.assertIn("7/install=active", steps)

    def test_the_revert_download_percent_counts_a_resume_that_continues_the_file(
        self,
    ) -> None:
        script = self.ota_watch_script([
            "MITM GET /old-ota.zip sni=portalupdates.facebook.com alpn=http/1.1 range=None",
            "SENT old-ota.zip 250/1000 (25%)",
            "MITM GET /old-ota.zip sni=portalupdates.facebook.com alpn=http/1.1 range=bytes=250-",
            "SENT old-ota.zip 500/1000 (50%)",
            "SENT old-ota.zip 1000/1000 (100%)",
            "SERVED old-ota.zip 250-999 (750 bytes)",
        ])
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        progress = re.findall(r"^PROGRESS: (.*)$", result.stdout, re.M)
        steps = re.findall(r"^STEP: (.*)$", result.stdout, re.M)
        self.assertEqual(
            progress,
            [
                "Firmware download: 25%",
                "Firmware download: 50%",
                "Firmware download: 100%",
                "Firmware installing...",
            ],
        )
        self.assertIn("7/download=done", steps)

    def test_the_revert_download_percent_counts_a_resume_from_an_earlier_run(
        self,
    ) -> None:
        script = self.ota_watch_script([
            "MITM GET /old-ota.zip sni=portalupdates.facebook.com alpn=http/1.1 range=bytes=400-",
            "SENT old-ota.zip 500/1000 (50%)",
            "SENT old-ota.zip 1000/1000 (100%)",
            "SERVED old-ota.zip 400-999 (600 bytes)",
        ])
        result = self.run_screen_powershell(script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        progress = re.findall(r"^PROGRESS: (.*)$", result.stdout, re.M)
        steps = re.findall(r"^STEP: (.*)$", result.stdout, re.M)
        self.assertEqual(
            progress,
            [
                "Firmware download: 50%",
                "Firmware download: 100%",
                "Firmware installing...",
            ],
        )
        self.assertIn("7/download=done", steps)
        self.assertIn("7/install=active", steps)

    def test_the_setup_screen_note_names_the_runs_that_keep_the_check_off(
        self,
    ) -> None:
        tools = ROOT.parent / "tools/OpenPortalTools.ps1"
        if not tools.is_file():
            self.skipTest("the OpenPortal launcher files are not here")
        body = re.search(
            r"function Install-SetupScreen \{(.*?)^\}",
            tools.read_text(encoding="utf-8"),
            re.S | re.M,
        )
        if not body:
            self.fail("the helper has no setup screen installer")
        note = body.group(1)
        self.assertNotIn("The run turns that check off later anyway", note)
        self.assertIn("phase 1", note)
        self.assertIn("left with it off", note)
        self.assertIn("read it first", note)

    def test_the_readme_lists_the_network_check_before_the_update_server(
        self,
    ) -> None:
        path = ROOT.parent / "ota-server/README.txt"
        if not path.is_file():
            self.skipTest("the OTA revert readme is not part of this checkout")
        text = path.read_text(encoding="utf-8")
        section = text[text.index("What you will see"):]
        step = re.search(r"^2\. (.*?)(?=\n3\. )", section, re.M | re.S)
        if not step:
            self.fail("the readme has no second step under 'What you will see'")
        line = " ".join(step.group(1).split())
        self.assertIn("same network", line)
        self.assertIn("update server", line)
        self.assertLess(line.index("same network"), line.index("update server"))

    @staticmethod
    def step_table_keys(text: str) -> dict[int, set[str]]:
        defined: dict[int, set[str]] = {}
        phase: int | None = None
        for line in text.splitlines():
            start = re.match(
                r'\s*(\d+) = @\{ (?:Item = "[^"]*"; )?Steps = @\(', line
            )
            if start:
                phase = int(start.group(1))
                defined[phase] = set()
                continue
            if phase is None:
                continue
            if re.match(r"\s*\) \}", line):
                phase = None
                continue
            defined[phase].update(re.findall(r'Key = "([^"]+)"', line))
        return defined


if __name__ == "__main__":
    unittest.main()
