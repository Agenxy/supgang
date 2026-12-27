#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Prove that an older release and this one work together while computers are updated one at a time. GPL-3.0-or-later.

Pairs two throwaway computers, one on each release, in both arrangements: first
the older release invites, then this one does. For each pair it checks that the
two connect, that a tunnel carries 1 MiB intact in each direction, that an
exposure limited with `--only` on the newer computer admits and refuses an
older caller, and that a block on the newer computer works against it. Last,
it runs the older computer's state with this release and checks that it
reconnects with the same identity and carries a tunnel again.

Every computer lives in a temporary directory, listens and advertises only on
loopback, and maps no router port. A third member is enrolled only so that a
limit can name someone else; it never runs. Never point this at a real state
directory; it makes its own and takes no option for one.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator
import contextlib
import hashlib
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time

COMMAND_SECONDS = 60
READY_SECONDS = 60
CONNECT_SECONDS = 90
STOP_SECONDS = 20
PAYLOAD_BYTES = 1024 * 1024
SOCKET = "control.sock"
SERVICE = "echo"
# What `connect` exits with when the peer refuses a service (ADR 0003).
REFUSED_EXIT = 3


class Failure(Exception):
    """A pair of releases that did not work together as required."""


def supgang(binary: Path, state: Path, *arguments: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    # `connect` carries only application bytes on stdout, so it takes no --json.
    json_flag = [] if arguments[:1] == ("connect",) else ["--json"]
    return subprocess.run(
        [binary, *json_flag, "--state-dir", state, *arguments],
        check=False,
        capture_output=True,
        input=stdin if stdin is not None else b"",
        timeout=COMMAND_SECONDS,
    )


class Computer:
    """One throwaway computer: its state, its loopback port and its binary."""

    def __init__(self, root: Path, name: str, binary: Path, port: int) -> None:
        self.name = name
        self.state = root / name
        self.binary = binary
        self.port = port
        self.endpoints = root / f"{name}-endpoints.json"
        address = f"127.0.0.1:{port}"
        document = {"listen": address, "candidates": [{"kind": "local", "address": address}]}
        self.endpoints.write_text(json.dumps(document), encoding="utf-8")
        self.endpoints.chmod(0o600)
        self.node = ""
        self.service: subprocess.Popen[bytes] | None = None

    def command(self, *arguments: str) -> dict:
        result = supgang(self.binary, self.state, *arguments)
        if result.returncode != 0:
            raise Failure(f"{self.name}: {arguments} failed: {result.stdout!r}{result.stderr!r}")
        return json.loads(result.stdout)

    def start(self) -> None:
        socket_path = self.state / SOCKET
        socket_path.unlink(missing_ok=True)
        log = self.state.parent / f"{self.name}-run.log"
        with log.open("w", encoding="utf-8") as sink:
            self.service = subprocess.Popen(
                [self.binary, "--json", "--state-dir", self.state, "run", "--endpoints", self.endpoints,
                 "--retry-seconds", "1"],
                stdin=subprocess.DEVNULL,
                stdout=sink,
                stderr=subprocess.STDOUT,
            )
        deadline = time.monotonic() + READY_SECONDS
        while time.monotonic() < deadline:
            said = log.read_text(encoding="utf-8")
            if self.service.poll() is not None:
                raise Failure(f"{self.name} stopped while starting: {said}")
            if socket_path.exists() and '"status":"running"' in said:
                return
            time.sleep(0.05)
        raise Failure(f"{self.name} did not start within {READY_SECONDS} seconds")

    def stop(self) -> None:
        service, self.service = self.service, None
        if service is None or service.poll() is not None:
            return
        service.terminate()
        try:
            service.wait(STOP_SECONDS)
        except subprocess.TimeoutExpired:
            service.kill()
            service.wait(STOP_SECONDS)

    def connected_to(self, other: Computer) -> bool:
        peers = self.command("peers")["peers"]
        return any(row["node_id"] == other.node and row.get("connected") for row in peers)


def enrol(inviter: Computer, joiner: Computer) -> None:
    """Offline: the joiner asks, the inviter's root admits it, and each imports the other's contact."""
    files = inviter.state.parent
    request, bundle = files / f"{joiner.name}.request", files / f"{joiner.name}.bundle"
    joiner.node = joiner.command("join-request", str(request))["node_id"]
    inviter.command("invite", "--expect-node", joiner.node, str(request), str(bundle))
    joiner.command("join", "--expect-hive", inviter.command("status")["hive_id"], str(bundle))
    for source, sink in ((joiner, inviter), (inviter, joiner)):
        contact = files / f"{source.name}-to-{sink.name}.contact"
        contact.unlink(missing_ok=True)
        source.command("publish", "--endpoints", str(source.endpoints), str(contact))
        sink.command("import", str(contact))


def wait_connected(one: Computer, other: Computer, when: str) -> None:
    deadline = time.monotonic() + CONNECT_SECONDS
    while time.monotonic() < deadline:
        if one.connected_to(other) and other.connected_to(one):
            print(f"ok: {when}: {one.name} and {other.name} are connected both ways", flush=True)
            return
        time.sleep(0.5)
    raise Failure(f"{when}: {one.name} and {other.name} did not connect within {CONNECT_SECONDS} seconds")


@contextlib.contextmanager
def echo_server() -> Iterator[int]:
    """A loopback TCP server that returns everything it reads, after end of input."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    stopping = threading.Event()

    def serve(connection: socket.socket) -> None:
        with connection:
            chunks = []
            while chunk := connection.recv(65536):
                chunks.append(chunk)
            connection.sendall(b"".join(chunks))

    def accept() -> None:
        while not stopping.is_set():
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            threading.Thread(target=serve, args=(connection,), daemon=True).start()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stopping.set()
        thread.join()
        listener.close()


def round_trip(caller: Computer, target: Computer) -> tuple[bytes, subprocess.CompletedProcess[bytes]]:
    """Send 1 MiB of random bytes through a tunnel; return them and what came back."""
    payload = secrets.token_bytes(PAYLOAD_BYTES)
    deadline = time.monotonic() + CONNECT_SECONDS
    while True:
        result = supgang(caller.binary, caller.state, "connect", target.node, SERVICE, stdin=payload)
        # 75 is a transient setup failure, as while a session settles.
        if result.returncode != 75 or time.monotonic() > deadline:
            break
        time.sleep(1)
    return payload, result


def must_carry(caller: Computer, target: Computer, when: str) -> None:
    sent, result = round_trip(caller, target)
    if result.returncode != 0:
        raise Failure(f"{when}: {caller.name} -> {target.name} exited {result.returncode}: {result.stderr!r}")
    if result.stdout != sent:
        raise Failure(
            f"{when}: {caller.name} -> {target.name} returned {len(result.stdout)} bytes "
            f"that differ from the {len(sent)} sent"
        )
    digest = hashlib.sha256(sent).hexdigest()[:16]
    print(f"ok: {when}: {caller.name} -> {target.name} carried {len(sent)} bytes intact (sha256 {digest})", flush=True)


def must_refuse(caller: Computer, target: Computer, when: str) -> None:
    _, result = round_trip(caller, target)
    if result.returncode != REFUSED_EXIT or result.stdout:
        raise Failure(
            f"{when}: {caller.name} -> {target.name} was not refused: exit {result.returncode}, "
            f"{len(result.stdout)} bytes back, {result.stderr!r}"
        )
    print(f"ok: {when}: {caller.name} -> {target.name} is refused: {result.stderr.decode().strip()}", flush=True)


def must_be_shut_out(caller: Computer, target: Computer, when: str) -> None:
    """A blocked member loses its session, and a tunnel attempt carries nothing."""
    deadline = time.monotonic() + CONNECT_SECONDS
    while target.connected_to(caller):
        if time.monotonic() > deadline:
            raise Failure(f"{when}: {target.name} kept its session to {caller.name}")
        time.sleep(0.5)
    rows = [row for row in target.command("peers")["peers"] if row["node_id"] == caller.node]
    if not rows or not rows[0].get("blocked"):
        raise Failure(f"{when}: {target.name} does not list {caller.name} as blocked: {rows}")
    result = supgang(caller.binary, caller.state, "connect", target.node, SERVICE, stdin=b"blocked")
    if result.returncode == 0 or result.stdout:
        raise Failure(f"{when}: {caller.name} -> {target.name} still carried a tunnel")
    print(
        f"ok: {when}: {target.name} dropped the session and {caller.name}'s tunnel fails "
        f"(exit {result.returncode}): {result.stderr.decode().strip()}",
        flush=True,
    )


def prove_pair(root: Path, old: Path, new: Path, inviter_is_old: bool) -> None:
    arrangement = "older release invites" if inviter_is_old else "this release invites"
    print(f"== {arrangement}", flush=True)
    older = Computer(root, "older", old, 44381)
    newer = Computer(root, "newer", new, 44382)
    other = Computer(root, "other", new, 44383)
    inviter, joiner = (older, newer) if inviter_is_old else (newer, older)
    inviter.node = inviter.command("init")["node_id"]
    enrol(inviter, joiner)
    enrol(inviter, other)
    if inviter is not newer:
        # The newer computer names the third member in a limit, so it needs
        # its contact; the inviter already has it.
        contact = root / "other-to-newer.contact"
        other.command("publish", "--endpoints", str(other.endpoints), str(contact))
        newer.command("import", str(contact))
    with echo_server() as port:
        for computer in (older, newer):
            computer.command("expose", SERVICE, str(port))
        try:
            older.start()
            newer.start()
            status = newer.command("status")
            if status.get("router_mapping") not in (None, "disabled", "off"):
                raise Failure(f"a router mapping was attempted: {status.get('router_mapping')}")
            wait_connected(older, newer, arrangement)
            must_carry(older, newer, arrangement)
            must_carry(newer, older, arrangement)

            newer.command("expose", SERVICE, str(port), "--only", older.node)
            must_carry(older, newer, f"{arrangement}, limited to the older computer")
            newer.command("expose", SERVICE, str(port), "--only", other.node)
            must_refuse(older, newer, f"{arrangement}, limited to another member")
            newer.command("expose", SERVICE, str(port), "--everyone")

            newer.command("block", older.node)
            must_be_shut_out(older, newer, f"{arrangement}, older computer blocked")
            newer.command("unblock", older.node)
            wait_connected(older, newer, f"{arrangement}, after unblock")
            must_carry(older, newer, f"{arrangement}, after unblock")

            identity = older.command("status")["node_id"]
            older.stop()
            older.binary = new
            older.start()
            if older.command("status")["node_id"] != identity:
                raise Failure(f"{arrangement}: the upgraded computer has a new identity")
            wait_connected(older, newer, f"{arrangement}, older computer upgraded in place")
            must_carry(older, newer, f"{arrangement}, after the upgrade")
            must_carry(newer, older, f"{arrangement}, after the upgrade")
        finally:
            older.stop()
            newer.stop()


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
        for inviter_is_old in (True, False):
            # Supgang refuses state below a directory that others can write to.
            with tempfile.TemporaryDirectory(prefix=".mixed-release-", dir=Path.home()) as directory:
                prove_pair(Path(directory).resolve(), old, new, inviter_is_old)
    except (Failure, subprocess.TimeoutExpired) as failure:
        print(f"FAILED: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
