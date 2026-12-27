#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Run the vault commands against /dev/tpmrm0 backed by a software TPM.
GPL-3.0-or-later.

For a disposable Linux machine only, such as a CI runner. It uses sudo to give
the kernel a software TPM (swtpm behind the tpm_vtpm_proxy module), so the
unmodified supgang program opens the same device path as on a real computer. It
refuses to start where a TPM device already exists, so it can never reach a real
one, and it keeps all Supgang state in a temporary directory.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
import grp
import hashlib
import json
import os
from pathlib import Path
import pty
import pwd
import re
import subprocess
import sys
import tempfile
import time

MANAGER = Path("/dev/tpmrm0")
DIRECT = Path("/dev/tpm0")
GROUP = "tss"
COMMAND_SECONDS = 120
READY_SECONDS = 30
TOKEN = b"ghp_software_tpm_example"
UNIT_SOURCE = Path(__file__).resolve().parent.parent / "crates/supgang/src/platform_service/definition.rs"
# DER header of an Ed25519 SubjectPublicKeyInfo.
ED25519_DER = bytes.fromhex("302a300506032b6570032100")


class Failure(Exception):
    """A command that did not behave as required."""


def ok(message: str) -> None:
    print(f"ok: {message}", flush=True)


def sudo(*arguments: str | Path) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["sudo", *arguments], check=True, timeout=COMMAND_SECONDS, capture_output=True)


def wait(what: str, condition: Callable[[], bool]) -> None:
    until = time.monotonic() + READY_SECONDS
    while not condition():
        if time.monotonic() > until:
            raise Failure(f"timed out waiting: {what}")
        time.sleep(0.1)


class SoftwareTpm:
    """swtpm behind the kernel's proxy driver, with persistent state."""

    def __init__(self, state: Path) -> None:
        self.state = state
        self.pid_file = state / "pid"

    def start(self, mode: str = "0660", group: str = GROUP) -> None:
        sudo(
            "swtpm", "chardev", "--tpm2", "--vtpm-proxy", "--daemon",
            "--flags", "not-need-init", "--tpmstate", f"dir={self.state}",
            "--pid", f"file={self.pid_file}",
        )
        wait("the TPM device", MANAGER.exists)
        if not MANAGER.is_char_device():
            raise Failure(f"{MANAGER} is not a device")
        # What the udev rule of tpm-udev or tpm2-tss does on a real computer.
        sudo("udevadm", "settle")
        sudo("chown", f"root:{group}", str(MANAGER))
        sudo("chmod", mode, str(MANAGER))

    def stop(self) -> None:
        if sudo("find", self.state, "-name", "pid").stdout:
            sudo("pkill", "-F", str(self.pid_file))
            wait("the TPM device to go", lambda: not MANAGER.exists())
            sudo("rm", "-f", str(self.pid_file))

    def replace(self) -> None:
        """A TPM that lost its seeds, as after clearing it in the firmware."""
        self.stop()
        sudo("find", self.state, "-type", "f", "-delete")
        self.start()


class Vault:
    """The supgang program on throwaway state, as a freshly signed-in user."""

    def __init__(self, program: Path, root: Path) -> None:
        self.program = program
        self.state = root / "state"
        self.root = root
        self.user = pwd.getpwuid(os.getuid()).pw_name

    def line(self, *arguments: str) -> list[str]:
        # sudo starts a session with the groups the account has now.
        return ["sudo", "-u", self.user, "--", *self.bare(*arguments)]

    def bare(self, *arguments: str) -> list[str]:
        return [str(self.program), "--state-dir", str(self.state), *arguments]

    def run(self, *arguments: str, secret: bytes = b"") -> bytes:
        result = subprocess.run(
            self.line(*arguments), input=secret, check=False, capture_output=True, timeout=COMMAND_SECONDS
        )
        if result.returncode != 0:
            raise Failure(f"{arguments} failed: {result.stdout!r} {result.stderr!r}")
        return result.stdout

    def refused(self, line: list[str], *expected: str, secret: bytes = b"value") -> None:
        result = subprocess.run(line, input=secret, check=False, capture_output=True, timeout=COMMAND_SECONDS)
        said = (result.stdout + result.stderr).decode()
        if result.returncode == 0:
            raise Failure(f"{line} succeeded: {said}")
        for text in expected:
            if text not in said:
                raise Failure(f"{line} did not say {text!r}: {said}")
        if "Mac's vault" in said or "this Mac" in said:
            raise Failure(f"a Linux message names a Mac: {said}")
        ok(f"refused: {said.strip()}")

    def at_terminal(self, *arguments: str) -> None:
        """Run one command that insists on an interactive terminal."""
        controller, terminal = pty.openpty()
        try:
            result = subprocess.run(
                self.line(*arguments), stdin=terminal, check=False, capture_output=True, timeout=COMMAND_SECONDS
            )
        finally:
            os.close(terminal)
            os.close(controller)
        if result.returncode != 0:
            raise Failure(f"{arguments} failed: {result.stdout!r} {result.stderr!r}")

    def hardware(self) -> tuple[str, str]:
        """The status and detail of the doctor's vault check."""
        result = subprocess.run(
            self.line("--json", "doctor"), check=False, capture_output=True, timeout=COMMAND_SECONDS
        )
        for check in json.loads(result.stdout)["checks"]:
            if check["id"] == "vault-hardware":
                return check["status"], check["detail"]
        raise Failure("doctor has no vault-hardware check")


def expect(name: str, actual: object, wanted: object) -> None:
    if actual != wanted:
        raise Failure(f"{name}: got {actual!r}, wanted {wanted!r}")
    ok(name)


def sandbox() -> list[str]:
    """The service unit's own restrictions, read from the code that writes it."""
    unit = re.search(r"NoNewPrivileges=true.*?KeyringMode=private", UNIT_SOURCE.read_text(encoding="utf-8"))
    if unit is None:
        raise Failure("the service unit's restrictions were not found")
    return [part for line in unit.group().split("\\n") for part in ("-p", line)]


def no_access(vault: Vault, tpm: SoftwareTpm) -> None:
    vault.run("init")
    vault.refused(vault.line("vault", "add", "early"), "no TPM 2.0 device", "/dev/tpmrm0")
    expect("doctor warns without a TPM", vault.hardware()[0], "warning")

    # The account is not yet in the group: root alone may open the device.
    tpm.start()
    vault.refused(vault.line("vault", "add", "early"), "may not use the TPM", GROUP, "sign in again")
    sudo("usermod", "-aG", GROUP, vault.user)
    # This process signed in before that, so its own children still may not.
    vault.refused(vault.bare("vault", "add", "early"), "may not use the TPM")
    expect("no refusal left a vault behind", (vault.state / "vault.cbor").exists(), False)
    status, detail = vault.hardware()
    expect("doctor is ready after a new sign-in", status, "ok")
    if "owner presence cannot be confirmed" not in detail:
        raise Failure(f"doctor hides what is weaker: {detail}")


def secrets(vault: Vault) -> None:
    vault.run("vault", "add", "github", "--note", "for agents", secret=TOKEN + b"\n")
    listing = json.loads(vault.run("--json", "vault", "list"))
    expect("the listing names the TPM", listing["custody"], "tpm2")
    expect("get returns the secret to a pipe", vault.run("vault", "get", "github"), TOKEN)
    child = vault.run("vault", "run", "--env", "GH_TOKEN=github", "--", "printenv", "GH_TOKEN")
    expect("run gives it to the program", child, TOKEN + b"\n")
    if TOKEN in (vault.state / "vault.cbor").read_bytes():
        raise Failure("the vault file holds the secret in clear")
    with ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(lambda _: vault.run("vault", "get", "github"), range(16)))
    expect("sixteen reads at once all succeed", set(answers), {TOKEN})
    vault.refused(vault.line("vault", "add", "x", "--from-keychain", "service"), "stdin")
    vault.refused(vault.line("vault", "lms-keygen", "root"), "owner's presence", "PIN does not count")


def signatures(vault: Vault) -> None:
    vault.at_terminal("vault", "keygen", "--signing", "ed25519", "launcher")
    digest = hashlib.sha256(b"artifact").digest()
    signed = json.loads(vault.run("--json", "sign", "launcher", "--context", "build.stage", "--sha256", digest.hex()))
    public = json.loads(vault.run("--json", "vault", "public-key", "launcher"))["public_key"]
    files = {name: vault.root / name for name in ("public.der", "message", "signature")}
    files["public.der"].write_bytes(ED25519_DER + bytes.fromhex(public))
    files["message"].write_bytes(b"supgang-sign/v1\0build.stage\0" + digest)
    files["signature"].write_bytes(bytes.fromhex(signed["signature"]))
    subprocess.run(
        ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", files["public.der"],
         "-rawin", "-in", files["message"], "-sigfile", files["signature"]],
        check=True, capture_output=True, timeout=COMMAND_SECONDS,
    )
    ok("openssl verifies a signature from the vault")


def ssh(vault: Vault) -> None:
    vault.at_terminal("vault", "keygen", "--ssh", "ed25519", "login")
    public = vault.run("vault", "ssh-public-key", "login")
    key = vault.root / "login.pub"
    key.write_bytes(public)
    signers = vault.root / "signers"
    signers.write_bytes(b"owner " + public)
    message = vault.root / "message.txt"
    message.write_bytes(b"signed through the agent\n")
    runtime = vault.root / "agent"
    runtime.mkdir(mode=0o700)
    socket = runtime / "socket"
    agent = subprocess.Popen(
        vault.line("ssh-agent", "--socket", str(socket), "--key", "login"),
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        # sudo passes on a signal only when it comes from another group.
        start_new_session=True,
    )
    try:
        wait("the SSH agent", socket.exists)
        environment = {**os.environ, "SSH_AUTH_SOCK": str(socket)}
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", key, "-n", "file", message],
            check=True, env=environment, capture_output=True, timeout=COMMAND_SECONDS,
        )
        subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", signers, "-I", "owner", "-n", "file", "-s", f"{message}.sig"],
            check=True, input=message.read_bytes(), capture_output=True, timeout=COMMAND_SECONDS,
        )
    finally:
        sudo("kill", str(agent.pid))
        agent.wait(timeout=READY_SECONDS)
    ok("ssh-keygen signs through the agent and verifies the result")


def service_sandbox(vault: Vault) -> None:
    result = subprocess.run(
        ["sudo", "systemd-run", "--quiet", "--pipe", "--wait", "--collect", "-p", f"User={vault.user}",
         *sandbox(), *vault.bare("vault", "get", "github")],
        check=False, capture_output=True, stdin=subprocess.DEVNULL, timeout=COMMAND_SECONDS,
    )
    if result.returncode != 0:
        raise Failure(f"under the service's restrictions: {result.stderr!r}")
    expect("the TPM works under the service unit's restrictions", result.stdout, TOKEN)


def lifetimes(vault: Vault, tpm: SoftwareTpm) -> None:
    tpm.stop()
    vault.refused(vault.line("vault", "get", "github"), "no TPM 2.0 device")
    tpm.start()
    expect("the secret survives a restart of the TPM", vault.run("vault", "get", "github"), TOKEN)

    before = (vault.state / "vault.cbor").read_bytes()
    tpm.replace()
    vault.refused(vault.line("vault", "get", "github"), "cleared or replaced")
    vault.refused(vault.line("vault", "add", "more"), "cleared or replaced")
    expect("nothing was sealed to the lost key", (vault.state / "vault.cbor").read_bytes(), before)
    (vault.state / "vault.cbor").rename(vault.state / "vault.cbor.retired")
    vault.run("vault", "add", "github", secret=TOKEN)
    expect("a new vault works on the new seed", vault.run("vault", "get", "github"), TOKEN)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--supgang", type=Path, required=True, help="the built program")
    program = parser.parse_args().supgang.resolve(strict=True)
    if sys.platform != "linux" or os.getuid() == 0:
        raise Failure("run this on Linux, as an ordinary user with sudo")
    if MANAGER.exists() or DIRECT.exists():
        raise Failure("this machine already has a TPM device; it is never used for a test")
    try:
        grp.getgrnam(GROUP)
    except KeyError:
        sudo("groupadd", "--system", GROUP)
    if pwd.getpwuid(os.getuid()).pw_name in grp.getgrnam(GROUP).gr_mem:
        raise Failure(f"this account is already in {GROUP}, so a denied open cannot be shown")
    sudo("modprobe", "tpm_vtpm_proxy")
    # Supgang refuses state below a directory other accounts can write to.
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix=".supgang-tpm-") as directory:
        root = Path(directory)
        seeds = root / "tpm"
        seeds.mkdir()
        # The swtpm package's AppArmor profile wants its owner to run it.
        sudo("chown", "root", str(seeds))
        vault, tpm = Vault(program, root), SoftwareTpm(seeds)
        try:
            no_access(vault, tpm)
            secrets(vault)
            signatures(vault)
            ssh(vault)
            service_sandbox(vault)
            lifetimes(vault, tpm)
        finally:
            tpm.stop()
            sudo("rm", "-rf", str(seeds))
    print("The vault works end to end on a software TPM 2.0.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Failure as failure:
        print(f"FAILED: {failure}", file=sys.stderr)
        raise SystemExit(1) from None
