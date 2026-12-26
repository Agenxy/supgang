#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Prove that an older release refuses to start while an owner limit is set,
and ignores a service hold marker and the silence counts and limits. GPL-3.0-or-later.

Runs the older binary on a throwaway identity in a temporary directory, with a
settings file or tunnel policy that the newer binary wrote. The runs without a
limit must start: without them, a refusal would show nothing about the limit.
It also runs each release's client against the other's service, and each must
fail rather than drop an exposure's member limit. The services listen on
loopback, know only a second throwaway member that never runs, and map no
router port. Never point this at a real state directory; it makes its own and
takes no option for one.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator
import contextlib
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
# What a release with exposures says when its service cannot load the tunnel
# policy. The start just before it differs only by the limit, so this is it.
POLICY_REFUSAL = "service configuration is invalid"
# What this release says when asked to expose a limited service to everyone.
LIMIT_KEPT = "this service is limited to named members"
# What this release says when the running service predates member limits.
LIMIT_UNSUPPORTED = "cannot limit an exposure to named members"
SOCKET = "control.sock"
# The marker `supgang service stop --hold` writes. A unit test in
# crates/supgang/src/service_hold/tests.rs pins these exact bytes.
HOLD_FILE = "service-hold.json"
HOLD_MARKER = b'{"version":1,"reason":"older release check","since":1766400000}'


class Failure(Exception):
    """A release that did not behave as required."""


def loopback_endpoints(path: Path, port: int) -> Path:
    """Write an endpoints file that listens and advertises only on loopback."""
    address = f"127.0.0.1:{port}"
    document = {"listen": address, "candidates": [{"kind": "local", "address": address}]}
    path.write_text(json.dumps(document), encoding="utf-8")
    path.chmod(0o600)
    return path


def supgang(binary: Path, state: Path, *arguments: str) -> str:
    """Run one command on throwaway state and return what it printed."""
    result = subprocess.run(
        [binary, "--json", "--state-dir", state, *arguments],
        check=False,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=COMMAND_SECONDS,
    )
    if result.returncode != 0:
        raise Failure(f"{arguments} failed: {result.stdout}{result.stderr}")
    return result.stdout


class Owner:
    """One throwaway computer that both releases run on."""

    def __init__(self, root: Path, old: Path, new: Path) -> None:
        self.state = root / "state"
        self.old = old
        self.new = new
        self.endpoints = loopback_endpoints(root / "endpoints.json", 44399)

    def command(self, binary: Path, *arguments: str) -> str:
        return supgang(binary, self.state, *arguments)

    def must_fail(self, binary: Path, arguments: tuple[str, ...], when: str, reason: str = "") -> None:
        result = subprocess.run(
            [binary, "--json", "--state-dir", self.state, *arguments],
            check=False,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=COMMAND_SECONDS,
        )
        said = f"{result.stdout}{result.stderr}".strip()
        if result.returncode == 0:
            raise Failure(f"{when}: {arguments} SUCCEEDED: {said}")
        if reason not in said:
            raise Failure(f"{when}: {arguments} failed, but not because {reason!r}: {said}")
        print(f"ok: {when}: it fails: {said}", flush=True)

    def enrol(self) -> str:
        """Make a second throwaway computer a member and import its contact.

        It never runs and advertises only a loopback address; it only gives the
        owner a member to name."""
        member, files = self.state.parent / "member", self.state.parent
        hive = json.loads(self.command(self.new, "status"))["hive_id"]
        node = json.loads(supgang(self.new, member, "join-request", str(files / "request")))["node_id"]
        self.command(self.new, "invite", "--expect-node", node, str(files / "request"), str(files / "bundle"))
        supgang(self.new, member, "join", "--expect-hive", hive, str(files / "bundle"))
        endpoints = loopback_endpoints(files / "member-endpoints.json", 44398)
        supgang(self.new, member, "publish", "--endpoints", str(endpoints), str(files / "contact"))
        self.command(self.new, "import", str(files / "contact"))
        return node

    def limit(self, name: str) -> list[str] | None:
        """The members this release's own listing names for one exposure."""
        for exposure in json.loads(self.command(self.new, "exposures"))["exposures"]:
            if exposure["name"] == name:
                return exposure.get("only")
        raise Failure(f"{name} is not exposed")

    @contextlib.contextmanager
    def serving(self, binary: Path) -> Iterator[None]:
        """Run one release's service until the block ends."""
        service, socket, log = self._start(binary)
        try:
            ran, said = self._watch(service, socket, log)
            if not ran:
                raise Failure(f"{binary} did not start: {said}")
            yield
        finally:
            self._stop(service)

    def run_old(self) -> tuple[bool, str]:
        """Start the older service. Return whether it ran, and what it said."""
        service, socket, log = self._start(self.old)
        try:
            return self._watch(service, socket, log)
        finally:
            self._stop(service)

    def _start(self, binary: Path) -> tuple[subprocess.Popen[bytes], Path, Path]:
        socket = self.state / SOCKET
        socket.unlink(missing_ok=True)
        log = self.state.parent / "run.log"
        with log.open("w", encoding="utf-8") as sink:
            service = subprocess.Popen(
                [binary, "--json", "--state-dir", self.state, "run", "--endpoints", self.endpoints],
                stdin=subprocess.DEVNULL,
                stdout=sink,
                stderr=subprocess.STDOUT,
            )
        return service, socket, log

    @staticmethod
    def _stop(service: subprocess.Popen[bytes]) -> None:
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

    def must_refuse(self, when: str, reason: str = SETTINGS_REFUSAL, file: str = "settings.toml") -> None:
        saved = (self.state / file).read_text(encoding="utf-8")
        ran, said = self.run_old()
        if ran:
            raise Failure(f"{when}: the older release STARTED with this {file}:\n{saved}")
        if reason not in said:
            raise Failure(f"{when}: it refused, but not because of the {file}: {said}")
        print(f"ok: {when}: it refuses and never opens its socket: {said.strip()}", flush=True)


def prove(root: Path, old: Path, new: Path, checks: str) -> None:
    """Take the older release through every limit it predates."""
    owner = Owner(root, old, new)
    owner.command(old, "init")
    owner.must_start("before any limit")
    if checks == "all":
        prove_settings(owner)
    prove_hold_ignored(owner, old, new)
    prove_exposure_limit(owner)
    prove_silence_ignored(owner)


def prove_settings(owner: Owner) -> None:
    """Take a release from before settings through both settings limits."""
    new = owner.new
    member = secrets.token_hex(32)
    owner.command(new, "block", member)
    owner.must_refuse("with only a member blocked")
    owner.command(new, "config", "set", "--remote-signing", "off")
    owner.must_refuse("with a member blocked and remote signing off")
    owner.command(new, "unblock", member)
    owner.must_refuse("with only remote signing off")
    owner.command(new, "config", "set", "--remote-signing", "on")
    owner.must_start("after every limit is lifted")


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


def prove_exposure_limit(owner: Owner) -> None:
    """Take both releases through an exposure limited to one member."""
    old, new = owner.old, owner.new
    member = owner.enrol()
    owner.command(new, "expose", "web", "8080")
    owner.must_start("with a service exposed to every member, saved by this release")
    owner.command(new, "expose", "web", "8080", "--only", member)
    owner.must_refuse("with a service limited to one member", POLICY_REFUSAL, "tunnels.json")
    with owner.serving(new):
        owner.must_fail(old, ("exposures",), "an older client listing a limited exposure from this service")
        owner.must_fail(
            old,
            ("expose", "web", "8080"),
            "an older client re-exposing a limited service to every member",
            LIMIT_KEPT,
        )
        if owner.limit("web") != [member]:
            raise Failure(f"the limit changed under an older client: {owner.limit('web')}")
        print("ok: the limit is unchanged", flush=True)
    owner.command(new, "unexpose", "web")
    owner.must_start("after the limited service is unexposed")
    with owner.serving(old):
        owner.must_fail(
            new,
            ("expose", "web", "8080", "--only", member),
            "this client limiting an exposure on an older service",
            LIMIT_UNSUPPORTED,
        )
    if "web" in (owner.state / "tunnels.json").read_text(encoding="utf-8"):
        raise Failure("the older service saved the exposure without its limit")
    print("ok: the older service saved nothing", flush=True)


def prove_silence_ignored(owner: Owner) -> None:
    """The silence counts and limits are local display state in files of their
    own: an older release must start with them and not read them."""
    old, new = owner.old, owner.new
    member = json.loads(owner.command(new, "peers"))["peers"][0]["node_id"]
    owner.command(new, "config", "silence", "--after-hours", "24")
    owner.command(new, "config", "silence", "--after-hours", "48", "--member", member)
    with owner.serving(new):
        pass
    for name in ("member-silence.json", "silence-limits.json"):
        if not (owner.state / name).is_file():
            raise Failure(f"this release did not save {name}")
    owner.must_start("with saved silence counts and limits")
    peers = json.loads(owner.command(old, "peers"))
    if any("silence" in row for row in peers["peers"]):
        raise Failure(f"the older release reported silence: {peers}")
    print("ok: with saved silence counts and limits: the older release's peers are unchanged", flush=True)
    silence = json.loads(owner.command(new, "peers"))["peers"][0].get("silence", {})
    if silence.get("silent_after_seconds") != 48 * 3600:
        raise Failure(f"this release did not read the limits it saved: {silence}")
    print("ok: with saved silence counts and limits: this release reports them", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old", type=Path, required=True, help="the older release's binary")
    parser.add_argument("--new", type=Path, required=True, help="this source tree's binary")
    parser.add_argument(
        "--checks",
        choices=("all", "exposure-limit"),
        default="all",
        help="all limits, for a release from before settings; or only the member limit on exposures",
    )
    arguments = parser.parse_args()
    old, new = arguments.old.resolve(strict=True), arguments.new.resolve(strict=True)
    for binary in (old, new):
        version = subprocess.run([binary, "--version"], check=True, capture_output=True, timeout=COMMAND_SECONDS)
        print(f"{binary}: {version.stdout.decode().strip()}", flush=True)
    try:
        # Supgang refuses state below a directory that others can write to, as
        # the system's temporary directory is.
        with tempfile.TemporaryDirectory(prefix=".older-release-", dir=Path.home()) as directory:
            prove(Path(directory).resolve(), old, new, arguments.checks)
    except (Failure, subprocess.TimeoutExpired) as failure:
        print(f"FAILED: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
