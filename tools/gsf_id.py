"""Print the device's GSF ID in both forms Google's registration page has taken.

The ID is the "android_id" value in the "main" table of Google Services Framework's
database. Google Services stores it as a decimal number, and the registration page has
asked for it in hexadecimal since 2018, so both are printed: a line starting with
"hex=" holding the 16-character hexadecimal form, and a line starting with "decimal="
holding the decimal form. Nothing is printed when the database holds no such value. A
value that is not a number, or is outside the 64-bit range, is reported on stderr and the
command exits with status 1. A missing database, or one that cannot be read, is reported
the same way.

A value that contains a hexadecimal letter, or is 16 hexadecimal digits long, is taken
to be hexadecimal already, so a database that stores the ID that way is read correctly
too. A negative value is the same 64-bit number stored as a signed decimal, so it is
printed in its unsigned form.

Given a database path, the copy on the PC is read directly. Given --serial and
--provisioner, the provisioner's dump-only run copies the database off the Portal, the
copy is pulled back, and the ID is printed from it.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile


GSF_DB_REMOTE = "/data/local/tmp/portal-gsf-db"


def print_database(database: str) -> int:
    if not pathlib.Path(database).exists():
        print(f"the GSF database was not found: {database}", file=sys.stderr)
        return 1
    try:
        connection = sqlite3.connect(database)
        try:
            row = connection.execute(
                "select value from main where name = 'android_id'"
            ).fetchone()
        finally:
            connection.close()
    except sqlite3.Error as error:
        print(f"could not read the GSF database: {error}", file=sys.stderr)
        return 1
    if not row or not row[0]:
        return 0
    stored = row[0].strip()
    hexadecimal = any(character in "abcdefABCDEF" for character in stored) or (
        len(stored) == 16
        and all(character in "0123456789abcdefABCDEF" for character in stored)
    )
    try:
        number = int(stored, 16 if hexadecimal else 10)
    except ValueError:
        print(f"the GSF ID is not a number: {stored}", file=sys.stderr)
        return 1
    if number < -(1 << 63) or number > (1 << 64) - 1:
        print(f"the GSF ID is out of range: {stored}", file=sys.stderr)
        return 1
    if number < 0:
        number += 1 << 64
    print(f"hex={number:016x}")
    print(f"decimal={number}")
    return 0


def find_adb(explicit: str | None) -> str:
    if explicit:
        return explicit
    found = shutil.which("adb")
    if found:
        return found
    repository = pathlib.Path(__file__).resolve().parent.parent
    for candidate in (
        repository / "deps" / "platform-tools" / "adb.exe",
        repository / "deps" / "platform-tools" / "adb",
    ):
        if candidate.is_file():
            return str(candidate)
    return "adb"


def read_from_device(
    serial: str,
    provisioner: str,
    adb: str | None = None,
    log_dir: str | None = None,
) -> int:
    if not serial:
        print("a serial is needed to copy the GSF database", file=sys.stderr)
        return 2
    provisioner_path = pathlib.Path(provisioner)
    if not provisioner_path.is_file():
        print(f"provisioner not found: {provisioner}", file=sys.stderr)
        return 1
    adb_path = find_adb(adb)
    environment = os.environ.copy()
    adb_directory = str(pathlib.Path(adb_path).parent)
    if adb_directory:
        environment["PATH"] = adb_directory + os.pathsep + environment.get("PATH", "")
    if log_dir:
        log_path = pathlib.Path(log_dir)
    else:
        log_path = pathlib.Path(tempfile.mkdtemp(prefix="portal-gsf-id-"))
    log_path.mkdir(parents=True, exist_ok=True)
    print(f"Logs: {log_path}")
    command = [
        sys.executable,
        str(provisioner_path),
        "--serial",
        serial,
        "--gsf-id-dump",
        "--skip-build",
        "--log-dir",
        str(log_path),
    ]
    try:
        completed = subprocess.run(command, env=environment)
    except OSError as error:
        print(f"could not start the provisioner: {error}", file=sys.stderr)
        return 1
    if completed.returncode != 0:
        print(
            f"the run to copy the GSF database failed (exit {completed.returncode})",
            file=sys.stderr,
        )
        return 1
    with tempfile.TemporaryDirectory(prefix="portal-gsf-read-") as temporary:
        database = pathlib.Path(temporary) / "gservices.db"
        for suffix, name in (("", "gservices.db"), ("-wal", "gservices.db-wal")):
            target = pathlib.Path(temporary) / name
            try:
                result = subprocess.run(
                    [
                        adb_path,
                        "-s",
                        serial,
                        "pull",
                        GSF_DB_REMOTE + suffix,
                        str(target),
                    ],
                    capture_output=True,
                    text=True,
                    env=environment,
                )
            except OSError as error:
                result = None
                if suffix == "":
                    print(f"could not run adb: {error}", file=sys.stderr)
                    return 1
            if suffix == "":
                if result is None or result.returncode != 0 or not target.is_file():
                    detail = ""
                    if result is not None:
                        detail = (result.stderr or result.stdout).strip()
                    print(
                        f"could not pull the GSF database copy: {detail}",
                        file=sys.stderr,
                    )
                    return 1
            elif result is None or result.returncode != 0 or not target.is_file():
                try:
                    target.unlink()
                except FileNotFoundError:
                    pass
        return print_database(str(database))


def main() -> int:
    if len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        return print_database(sys.argv[1])
    parser = argparse.ArgumentParser(
        description="Print a Portal's GSF ID in hexadecimal and decimal form."
    )
    parser.add_argument("database", nargs="?", help="local gservices.db copy to read")
    parser.add_argument("--serial", help="Portal adb serial for a dump-only run")
    parser.add_argument("--provisioner", help="path to provision_portal.py")
    parser.add_argument("--adb", help="path to adb, when it is not on PATH")
    parser.add_argument("--log-dir", help="folder for the provisioner's log")
    arguments = parser.parse_args()
    if arguments.serial:
        if not arguments.provisioner:
            parser.error("--serial requires --provisioner")
        if arguments.database:
            parser.error("give a database path or --serial, not both")
        return read_from_device(
            arguments.serial,
            arguments.provisioner,
            arguments.adb,
            arguments.log_dir,
        )
    if arguments.database:
        return print_database(arguments.database)
    parser.error("give a gservices.db path, or --serial and --provisioner")


if __name__ == "__main__":
    raise SystemExit(main())
