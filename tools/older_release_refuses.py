#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Prove that an older release refuses to start while an owner limit is set,
and ignores a service hold marker. GPL-3.0-or-later.

Runs the older binary on a throwaway identity in a temporary directory, with a
settings file that the newer binary wrote. The runs without a limit must start:
without them, a refusal would show nothing about the limit. The service listens
on loopback, has no peers and maps no router port. Never point this at a real
state directory; it makes its own and takes no option for one.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

COMMAND_SECONDS = 60
READY_SECONDS = 60
STOP_SECONDS = 20
STEADY_SECONDS = 2
# What every release with a settings file says when it does not know a section.
SETTINGS_REFUSAL = "settings file is invalid or corrupt"
SOCKET = "control.sock"
# The marker `supgang service stop --hold` writes. A unit test in
# crates/supgang/src/service_hold/tests.rs pins these exact bytes.
HOLD_FILE = "service-hold.json"
HOLD_MARKER = b'{"version":1,"reason":"older release check","since":1766400000}'


class Failure(Exception):
    """A release that did not behave as required."""


class Owner:
    """One throwaway computer that both releases run on."""

    def __init__(self, root: Path, old: Path, new: Path) -> None:
        self.state = root / "state"
        self.old = old
        self.new = new
        self.endpoints = root / "endpoints.json"
        document = {
            "listen": "127.0.0.1:44399",
            "candidates": [{"kind": "local", "address": "127.0.0.1:44399"}],
        }
        self.endpoints.write_text(json.dumps(document), encoding="utf-8")
        self.endpoints.chmod(0o600)

    def command(self, binary: Path, *arguments: str) -> str:
        result = subprocess.run(
            [binary, "--json", "--state-dir", self.state, *arguments],
            check=False,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=COMMAND_SECONDS,
        )
        if result.returncode != 0:
            raise Failure(f"{arguments} failed: {result.stdout}{result.stderr}")
        return result.stdout

    def run_old(self) -> tuple[bool, str]:
        """Start the older service. Return whether it ran, and what it said."""
        socket = self.state / SOCKET
        socket.unlink(missing_ok=True)
        log = self.state.parent / "run.log"
        with log.open("w", encoding="utf-8") as sink:
            service = subprocess.Popen(
                [self.old, "--json", "--state-dir", self.state, "run", "--endpoints", self.endpoints],
                stdin=subprocess.DEVNULL,
                stdout=sink,
                stderr=subprocess.STDOUT,
            )
            try:
                return self._watch(service, socket, log)
            finally:
                if service.poll() is None:
                    service.terminate()
                    try:
                        service.wait(STOP_SECONDS)
                    except subprocess.TimeoutExpired:
                        service.kill()
                        service.wait(STOP_SECONDS)

    def _watch(self, service: subprocess.Popen[bytes], socket: Path, log: Path) -> tuple[bool, str]:
        opened = False
        deadline = time.monotonic() + READY_SECONDS
        while time.monotonic() < deadline:
            opened = opened or socket.exists()
            code = service.poll()
            said = log.read_text(encoding="utf-8")
            if code is not None:
                if opened or socket.exists():
                    raise Failure(f"it opened its socket before it stopped with {code}: {said}")
                if code == 0:
                    raise Failure(f"it stopped without an error: {said}")
                return False, said
            if opened and '"status":"running"' in said:
                time.sleep(STEADY_SECONDS)
                if service.poll() is not None:
                    raise Failure(f"it stopped right after it was ready: {log.read_text(encoding='utf-8')}")
                return True, said
            time.sleep(0.02)
        raise Failure(f"it neither ran nor stopped within {READY_SECONDS} seconds: {log.read_text(encoding='utf-8')}")

    def must_start(self, when: str) -> None:
        ran, said = self.run_old()
        if not ran:
            raise Failure(f"{when}: the older release did not start: {said}")
        print(f"ok: {when}: it starts and reports that it is ready", flush=True)

    def must_refuse(self, when: str) -> None:
        settings = (self.state / "settings.toml").read_text(encoding="utf-8")
        ran, said = self.run_old()
        if ran:
            raise Failure(f"{when}: the older release STARTED with these settings:\n{settings}")
        if SETTINGS_REFUSAL not in said:
            raise Failure(f"{when}: it refused, but not because of the settings: {said}")
        print(f"ok: {when}: it refuses and never opens its socket: {said.strip()}", flush=True)


def prove(root: Path, old: Path, new: Path) -> None:
    """Take the older release through every combination of the two limits."""
    owner = Owner(root, old, new)
    member = secrets.token_hex(32)
    owner.command(old, "init")
    owner.must_start("before any limit")
    owner.command(new, "block", member)
    owner.must_refuse("with only a member blocked")
    owner.command(new, "config", "set", "--remote-signing", "off")
    owner.must_refuse("with a member blocked and remote signing off")
    owner.command(new, "unblock", member)
    owner.must_refuse("with only remote signing off")
    owner.command(new, "config", "set", "--remote-signing", "on")
    owner.must_start("after every limit is lifted")
    prove_hold_ignored(owner, old, new)


def prove_hold_ignored(owner: Owner, old: Path, new: Path) -> None:
    """A hold marker is local display state: an older release must not read it."""
    marker = owner.state / HOLD_FILE
    with marker.open("xb") as sink:
        sink.write(HOLD_MARKER)
    marker.chmod(0o600)
    owner.must_start("with a service hold marker")
    status = json.loads(owner.command(old, "status"))
    if status.get("service") != "stopped":
        raise Failure(f"the older release's status changed with a hold marker: {status}")
    print("ok: with a service hold marker: the older release's status is unchanged", flush=True)
    held = json.loads(owner.command(new, "status")).get("local_service", {})
    if held.get("state") != "held" or held.get("hold", {}).get("reason") != "older release check":
        raise Failure(f"this release did not read the marker it writes as a hold: {held}")
    print("ok: with a service hold marker: this release reports the hold", flush=True)
    marker.unlink()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old", type=Path, required=True, help="the older release's binary")
    parser.add_argument("--new", type=Path, required=True, help="this source tree's binary")
    arguments = parser.parse_args()
    old, new = arguments.old.resolve(strict=True), arguments.new.resolve(strict=True)
    for binary in (old, new):
        version = subprocess.run([binary, "--version"], check=True, capture_output=True, timeout=COMMAND_SECONDS)
        print(f"{binary}: {version.stdout.decode().strip()}", flush=True)
    try:
        # Supgang refuses state below a directory that others can write to, as
        # the system's temporary directory is.
        with tempfile.TemporaryDirectory(prefix=".older-release-", dir=Path.home()) as directory:
            prove(Path(directory).resolve(), old, new)
    except (Failure, subprocess.TimeoutExpired) as failure:
        print(f"FAILED: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
