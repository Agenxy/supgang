#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Prove Supgang's Linux service under the real systemd of a disposable machine.

GPL-3.0-or-later. This makes two throwaway accounts, drives them over SSH to
this same machine as an owner would, turns firewalls on and off, and removes
what it made. It needs passwordless sudo, an SSH server on this machine, ufw,
firewalld and the acl tools. Never run it on a computer that anyone uses: it asks for
--disposable-machine for that reason. A check that fails or does not run makes
the exit status 1. Addresses are removed from what it prints.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
import json
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time

from mixed_release_pair import echo_server

A, B = "sgaccepta", "sgacceptb"
SETUP = Path(__file__).with_name("setup_linux.py")
UNIT = "supgang.service"
PORT, PORT_B = 44330, 44331
COMMAND_SECONDS = 120
TOTAL_SECONDS = 25 * 60
CHANGED_ADDRESS = "10.123.45.1"
LINK = "sgaccept0"
ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\b(?:[0-9a-fA-F]{0,4}:){3,}[0-9a-fA-F]{0,4}\b")


class Failure(Exception):
    """A check that did not hold."""


def redact(text: str) -> str:
    return ADDRESS.sub("<address>", text)


def need(condition: object, what: str) -> None:
    if not condition:
        raise Failure(what)


class Plan:
    """The checks in order. A failed essential check stops the rest, which then count as not run."""

    def __init__(self) -> None:
        self.checks: list[tuple[str, Callable[[], object], bool]] = []

    def add(self, name: str, essential: bool = False) -> Callable[[Callable[[], object]], Callable[[], object]]:
        def keep(function: Callable[[], object]) -> Callable[[], object]:
            self.checks.append((name, function, essential))
            return function
        return keep

    def run(self, seconds: float = TOTAL_SECONDS) -> bool:
        deadline = time.monotonic() + seconds
        failed: list[str] = []
        stopped = ""
        for name, function, essential in self.checks:
            if not stopped and time.monotonic() > deadline:
                stopped = "the time for all checks ran out"
            if stopped:
                failed.append(name)
                print(f"NOT RUN {name}: {stopped}", flush=True)
                continue
            began = time.monotonic()
            try:
                detail, passed = function(), True
            except (Failure, subprocess.TimeoutExpired, ValueError, LookupError, OSError) as failure:
                detail, passed = f"{type(failure).__name__}: {failure}", False
            print(f"{'ok  ' if passed else 'FAIL'} {name} ({time.monotonic() - began:.1f}s)"
                  f"{': ' + redact(str(detail))[-3000:] if detail else ''}", flush=True)
            if not passed:
                failed.append(name)
                stopped = f"it needs the failed check: {name}" if essential else ""
        print(f"{len(self.checks) - len(failed)} of {len(self.checks)} checks passed.", flush=True)
        return bool(self.checks) and not failed


def run(argv: list[str], stdin: bytes = b"", ok: bool = True,
        seconds: float = COMMAND_SECONDS) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(argv, check=False, capture_output=True, input=stdin, timeout=seconds)
    if ok and result.returncode:
        raise Failure(f"{shlex.join(argv)[-200:]}: {said(result)}")
    return result


def said(result: subprocess.CompletedProcess[bytes]) -> str:
    text = (result.stdout[-1500:] + b" " + result.stderr[-1500:]).decode(errors="replace").strip()
    return f"exit {result.returncode}: {text}"


def root(*argv: str, stdin: bytes = b"", ok: bool = True) -> str:
    return run(["sudo", "-n", *argv], stdin, ok).stdout.decode(errors="replace")


def until(what: str, seconds: float, test: Callable[[], object]) -> str:
    began = time.monotonic()
    while not test():
        need(time.monotonic() - began < seconds, f"{what}: not within {seconds:.0f} seconds")
        time.sleep(1)
    return f"{what} after {time.monotonic() - began:.0f}s"


class Account:
    """A throwaway account, used only through SSH: the login's own umask, PATH and session."""

    def __init__(self, name: str, key: Path) -> None:
        self.name, self.key, self.home = name, key, f"/home/{name}"
        self.program = f"{self.home}/.local/bin/supgang"

    def add(self, program: Path) -> None:
        # An empty skeleton and no inherited access list, as on a fresh system:
        # a hosted runner adds both.
        skeleton = Path(self.key).with_name("skeleton")
        skeleton.mkdir(exist_ok=True)
        root("useradd", "--create-home", "--skel", str(skeleton), "--shell", "/bin/sh", self.name)
        root("setfacl", "--recursive", "--remove-all", self.home)
        root("install", "-d", "-o", self.name, "-g", self.name, "-m", "0700", f"{self.home}/.ssh")
        root("install", "-o", self.name, "-g", self.name, "-m", "0600", f"{self.key}.pub", f"{self.home}/.ssh/authorized_keys")
        self.install(program)

    def install(self, program: Path) -> None:
        # The login makes the folders, as a desktop or `make install` would.
        self.run("mkdir", "-p", f"{self.home}/.config", f"{self.home}/.local/bin")
        root("install", "-o", self.name, "-g", self.name, "-m", "0755", str(program), self.program)

    def remove(self) -> None:
        for command in (["loginctl", "disable-linger", self.name], ["loginctl", "terminate-user", self.name],
                        ["pkill", "-KILL", "-u", self.name], ["userdel", "--remove", self.name]):
            run(["sudo", "-n", *command], ok=False)

    def run(self, *argv: str, stdin: bytes = b"", ok: bool = True) -> subprocess.CompletedProcess[bytes]:
        return run(["ssh", "-T", "-i", str(self.key), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
                    "-o", f"UserKnownHostsFile={self.key}.known", "-o", "LogLevel=ERROR",
                    "-o", "ConnectTimeout=10", f"{self.name}@127.0.0.1", shlex.join(argv)], stdin, ok)

    def supgang(self, *argv: str, stdin: bytes = b"", ok: bool = True) -> subprocess.CompletedProcess[bytes]:
        return self.run(self.program, *argv, stdin=stdin, ok=ok)

    def json(self, *argv: str, ok: bool = True) -> dict:
        return json.loads(self.supgang("--json", *argv, ok=ok).stdout)

    def bare(self, *argv: str, home: bool = True, ok: bool = True) -> subprocess.CompletedProcess[bytes]:
        """As from cron: no login session, and none of its variables."""
        variables = ["PATH=/usr/bin:/bin", *([f"HOME={self.home}"] if home else [])]
        # Not `sudo -u`: on Fedora that opens a login session.
        return run(["sudo", "-n", "setpriv", f"--reuid={self.name}", f"--regid={self.name}", "--init-groups",
                    "env", "-i", *variables, *argv], ok=ok)

    def setup(self, *options: str, ok: bool = True) -> subprocess.CompletedProcess[bytes]:
        return self.run("/usr/bin/python3", "setup_linux.py", *options, ok=ok)

    def unit(self) -> dict[str, str]:
        text = self.run("systemctl", "--user", "show", UNIT,
                        "--property=MainPID,ActiveState,UnitFileState,ControlGroup").stdout.decode()
        return dict(line.split("=", 1) for line in text.splitlines())

    def processes(self) -> list[str]:
        """The supervisor, then its child, from the unit's own control group."""
        unit = self.unit()
        need(unit["ActiveState"] == "active" and UNIT in unit["ControlGroup"], f"the unit is not active: {unit}")
        members = Path(f"/sys/fs/cgroup{unit['ControlGroup']}/cgroup.procs").read_text().split()
        need(unit["MainPID"] in members, "the unit's main process is not in its control group")
        return [unit["MainPID"], *(pid for pid in members if pid != unit["MainPID"])]

    def running(self) -> bool:
        return self.json("service", "status", ok=False).get("running") is True

    def settled(self, without: str) -> bool:
        """Active and answering again, with the killed process gone from the unit."""
        return self.unit()["ActiveState"] == "active" and self.running() and without not in self.processes()

    def lingers(self) -> bool:
        return Path("/var/lib/systemd/linger", self.name).exists()

    def mode(self, path: str) -> str:
        return root("stat", "--format=%a", f"{self.home}/{path}").strip()

    def write(self, name: str, data: bytes) -> None:
        self.run("sh", "-c", f"umask 077; cat > {shlex.quote(name)}", stdin=data)


def service_checks(plan: Plan, a: Account, second: Path) -> None:
    @plan.add("a stock account has the folders this test is about")
    def _() -> object:
        facts = a.run("sh", "-c", "umask; printf '%s\\n' \"$PATH\"").stdout.decode().split("\n")
        need(facts[0] == "0002", f"the login umask is {facts[0]}, not 0002")
        listed = root("getfacl", "--absolute-names", "--skip-base", "/home", a.home).strip()
        need(not listed, f"an access control list makes this machine unlike a fresh one: {listed}")
        need(a.mode(".config") == "775" and a.mode(".local") == "775", "the login did not make group-writable folders")
        need(".local/bin" not in facts[1], "PATH over SSH already has ~/.local/bin")
        return f"umask {facts[0]}, ~/.config 0775, PATH {facts[1]}"

    @plan.add("a folder another account can write to is refused, by name, with the fix")
    def _() -> object:
        for change, back in ((["chmod", "0777", f"{a.home}/.local"], ["chmod", "0775", f"{a.home}/.local"]),
                             (["usermod", "-aG", a.name, "daemon"], ["gpasswd", "-d", "daemon", a.name])):
            root(*change)
            result = a.supgang("init", ok=False)
            root(*back)
            need(result.returncode and f"chmod go-w '{a.home}/.local'" in said(result), said(result))
        root("setfacl", "--modify", "user:daemon:rwx", f"{a.home}/.local")
        result = a.supgang("init", ok=False)
        root("setfacl", "--remove-all", f"{a.home}/.local")
        need(result.returncode and f"setfacl -b '{a.home}/.local'" in said(result), said(result))
        return None

    @plan.add("init, with a private group and umask 0002", essential=True)
    def _() -> object:
        a.supgang("init")
        need(a.mode(".local/state/supgang") == "700", "the state directory is not 0700")

    @plan.add("service install, on the same stock account", essential=True)
    def _() -> object:
        a.supgang("service", "install")
        need(a.running(), "not running after install")
        need(a.mode(".local/lib/supgang/bin/supgang") == "700", "the installed copy is not 0700")
        need(a.mode(f".config/systemd/user/{UNIT}") == "600", "the unit is not 0600")

    @plan.add("install changes neither enablement nor lingering, and status and doctor say how to")
    def _() -> object:
        status = a.json("service", "status")
        need(status["service"] == "running", f"service status calls it {status['service']}")
        need(a.unit()["UnitFileState"] == "disabled" and not a.lingers(), "install changed enablement or lingering")
        commands = f"systemctl --user enable {UNIT}, then sudo loginctl enable-linger {a.name}"
        need(a.json("status")["local_service"]["start_command"] == commands, "status does not name both commands")
        checks = {check["id"]: check for check in a.json("doctor", ok=False)["checks"]}
        need(commands in checks["local-service"]["detail"], "doctor does not name both commands")
        need(checks["platform-parity"]["status"] == "note", "doctor does not name what is weaker on Linux")

    @plan.add("service status without a login session, and with HOME unset")
    def _() -> object:
        a.run("true")
        for home in (True, False):
            state = [] if home else ["--state-dir", f"{a.home}/.local/state/supgang"]
            result = a.bare(a.program, "--json", *state, "service", "status", home=home, ok=False)
            need(result.returncode == 0 and json.loads(result.stdout)["running"], said(result))

    @plan.add("without lingering the service ends with the last login, and the error says what to do")
    def _() -> object:
        ended = until("the account's systemd ended", 60,
                      lambda: not run(["pgrep", "-u", a.name], ok=False).stdout)
        result = a.bare(a.program, "service", "status", ok=False)
        need(result.returncode and f"sudo loginctl enable-linger {a.name}" in said(result), said(result))
        return ended

    @plan.add("start, stop, hold, restart and refresh", essential=True)
    def _() -> object:
        need(not a.running(), "a unit that is not enabled started at login")
        a.supgang("service", "start")
        for words, running in ((["stop"], False), (["start"], True), (["restart"], True),
                               (["stop", "--hold", "acceptance"], False)):
            a.supgang("service", *words)
            need(a.running() == running, f"service {words[0]} left running={not running}")
        need(a.json("status")["local_service"]["state"] == "held", "the hold is not shown")
        a.supgang("service", "start")
        need(a.json("service", "status").get("hold") is None, "start left the hold")
        a.supgang("service", "refresh")
        need(a.running(), "not running after refresh")

    @plan.add("a killed supervisor and a killed payload both come back")
    def _() -> object:
        notes = []
        for index, name in enumerate(("supervisor", "payload")):
            before = a.processes()
            need(len(before) > index, f"there is no {name} process")
            root("kill", "-KILL", before[index])
            notes.append(until(f"{name} back", 60, lambda: a.settled(without=before[index])))
        return "; ".join(notes)

    @plan.add("service replace refuses a running service and installs a second build of a stopped one")
    def _() -> object:
        a.install(second)
        need(a.supgang("service", "replace", "--accept-no-way-back", ok=False).returncode, "replaced a running service")
        need(a.running(), "a refused replacement stopped the service")
        a.supgang("service", "stop")
        a.supgang("service", "replace", "--accept-no-way-back")
        a.supgang("service", "start")
        commit = a.json("service", "status")["running_commit"]
        version = run([str(second), "--version"]).stdout.decode()
        need(commit and commit[:7] in version, f"runs {commit}, not {version}")


def setup_checks(plan: Plan, a: Account) -> None:
    def firewall() -> str:
        return root("ufw", "show", "added") + root("cat", "/etc/ufw/ufw.conf", "/etc/ufw/user.rules")

    def tables() -> str:
        return root("nft", "--stateless", "list", "ruleset")

    @plan.add("the setup's dry run changes nothing and needs no administrator")
    def _() -> object:
        root("install", "-o", a.name, "-g", a.name, "-m", "0644", str(SETUP), f"{a.home}/setup_linux.py")
        before = (a.unit()["UnitFileState"], a.lingers(), tables())
        text = a.setup().stdout.decode()
        need((a.unit()["UnitFileState"], a.lingers(), tables()) == before, "the dry run changed something")
        need(f"sudo loginctl enable-linger {a.name}" in text and "Nothing was changed" in text, text)
        need(f"call it as {a.program}" in text, "the PATH note is missing")

    @plan.add("the setup without administrator rights changes nothing")
    def _() -> object:
        result = a.setup("--apply", ok=False)
        need(result.returncode and "Nothing this run changed remains" in said(result), said(result))
        need(a.unit()["UnitFileState"] == "disabled" and not a.lingers(), "a failed setup left a change")

    @plan.add("the setup with no active firewall leaves every table alone, and runs twice", essential=True)
    def _() -> object:
        root("tee", "/etc/sudoers.d/sgaccept", stdin=f"{a.name} ALL=(root) NOPASSWD: ALL\n".encode())
        root("nft", "-f", "-", stdin=b"table inet sgaccept { chain other { type filter hook input priority 5; policy accept; }\n}\n")
        before = tables()
        text = a.setup("--apply").stdout.decode()
        need(a.unit()["UnitFileState"] == "enabled" and a.lingers(), "not enabled or not lingering")
        need("sgaccept" in tables() and tables() == before, "the setup touched nftables")
        need(f"udp dport {PORT} accept" in text, "the setup does not say what to allow")
        need("nothing changed" in a.setup("--apply").stdout.decode(), "a second run changed something")
        need(a.json("status")["local_service"]["level"] == "ok", "status still names a gap")

    @plan.add("with lingering and the unit enabled, Supgang starts with nobody logged in")
    def _() -> object:
        # What the boot does: systemd starts a lingering account's instance itself.
        uid = root("id", "-u", a.name).strip()
        root("systemctl", "stop", f"user@{uid}.service")
        need(not run(["pgrep", "-u", a.name, "-x", "supgang"], ok=False).stdout, "still running")
        root("systemctl", "start", f"user@{uid}.service")
        return until("answering without a login", 60, lambda: a.bare(
            a.program, "--json", "status", ok=False).stdout.find(b'"state":"running"') >= 0)

    @plan.add("the setup undoes what it did, and no more")
    def _() -> object:
        a.setup("--uninstall")
        need(a.unit()["UnitFileState"] == "disabled" and not a.lingers(), "the setup's own changes remain")
        root("loginctl", "enable-linger", a.name)
        a.setup("--apply")
        a.setup("--uninstall")
        need(a.lingers(), "the setup turned off lingering that it had not turned on")

    @plan.add("the setup's ufw rule, only while ufw is active")
    def _() -> object:
        need("inactive" in root("ufw", "status"), "ufw is already active on this machine")
        root("ufw", "allow", "22/tcp")
        root("ufw", "--force", "enable")
        try:
            before = firewall()
            a.setup("--apply")
            need(f"ufw allow {PORT}/udp" in root("ufw", "show", "added"), "no rule was added")
            a.setup("--uninstall")
            need(firewall() == before, "ufw is not as it was")
            root("ufw", "allow", f"{PORT}/udp")
            a.setup("--apply")
            a.setup("--uninstall")
            need(f"ufw allow {PORT}/udp" in root("ufw", "show", "added"), "the owner's own rule was removed")
        finally:
            root("ufw", "--force", "disable")
        a.setup("--apply")
        need("inactive" in root("ufw", "status"), "the setup turned ufw on")
        a.setup("--uninstall")

    @plan.add("the setup's firewalld opening, running and saved")
    def _() -> object:
        def ports() -> list[list[str]]:
            return [root("firewall-cmd", *scope, "--list-ports").split() for scope in ([], ["--permanent"])]
        root("systemctl", "start", "firewalld")
        try:
            before = ports()
            a.setup("--apply")
            need(all(f"{PORT}/udp" in each for each in ports()), "the port is not open, or not saved")
            a.setup("--uninstall")
            need(ports() == before, "firewalld is not as it was")
        finally:
            root("systemctl", "stop", "firewalld")

    @plan.add("the setup's --stop outlasts a new login, and --apply ends it", essential=True)
    def _() -> object:
        a.setup("--apply")
        a.setup("--stop")
        need(not a.running() and a.unit()["UnitFileState"] == "disabled", "not stopped, or still enabled")
        a.setup("--apply")
        need(a.running(), "not running after --apply")


def network_checks(plan: Plan, a: Account, b: Account, port: int) -> None:
    nodes: dict[str, str] = {}

    def move(source: Account, sink: Account, name: str) -> None:
        sink.write(name, source.run("cat", name).stdout)

    def connected() -> bool:
        return any(peer["node_id"] == nodes[b.name] and peer.get("connected") for peer in a.json("peers")["peers"])

    def carry(size: int = 1024 * 1024) -> bool:
        payload = secrets.token_bytes(size)
        return a.supgang("connect", nodes[b.name], "echo", stdin=payload, ok=False).stdout == payload

    @plan.add("two members pair", essential=True)
    def _() -> object:
        route = run(["ip", "-4", "-o", "route", "get", "192.0.2.1"]).stdout.decode()
        address = f"{route.split('src ')[1].split()[0]}:{PORT_B}"
        b.write("endpoints.json", json.dumps({"listen": f"0.0.0.0:{PORT_B}",
                                              "candidates": [{"kind": "local", "address": address}]}).encode())
        nodes[b.name] = b.json("join-request", "b.request")["node_id"]
        move(b, a, "b.request")
        status = a.json("status")
        nodes[a.name] = status["node_id"]
        a.supgang("service", "stop")
        a.supgang("invite", "--expect-node", nodes[b.name], "b.request", "b.bundle")
        move(a, b, "b.bundle")
        b.supgang("join", "--expect-hive", status["hive_id"], "b.bundle")
        b.supgang("publish", "--endpoints", "endpoints.json", "b.contact")
        move(b, a, "b.contact")
        a.supgang("import", "b.contact")
        a.supgang("service", "start")
        root("loginctl", "enable-linger", b.name)
        b.supgang("service", "install", "--endpoints", "endpoints.json")
        return until("connected", 90, connected)

    @plan.add("an exposed service carries 1 MiB intact between the two services", essential=True)
    def _() -> object:
        b.supgang("expose", "echo", str(port))
        need(carry(), "the data did not come back intact")

    @plan.add("a new and a removed network address reach the peer")
    def _() -> object:
        def seen() -> bool:
            return CHANGED_ADDRESS in b.supgang("--json", "resolve", nodes[a.name], ok=False).stdout.decode()
        need(not seen(), "the test address is already in use")
        root("ip", "link", "add", LINK, "type", "dummy")
        root("ip", "address", "add", f"{CHANGED_ADDRESS}/24", "dev", LINK)
        root("ip", "link", "set", LINK, "up")
        first = until("new address seen", 90, seen)
        root("ip", "link", "delete", LINK)
        return f"{first}; {until('removed address gone', 90, lambda: not seen())}"

    @plan.add("after 90 seconds frozen, as in a suspend, the peers carry data again")
    def _() -> object:
        # A frozen process misses its timers and its peer gives up on it. The
        # clocks keep running, unlike in a real suspend, which needs a laptop.
        a.processes()
        freezer = f"/sys/fs/cgroup{a.unit()['ControlGroup']}/cgroup.freeze"
        root("tee", freezer, stdin=b"1")
        try:
            time.sleep(90)
        finally:
            root("tee", freezer, stdin=b"0")
        return until("data carried", 90, lambda: carry(1024))

    @plan.add("the peers reconnect after a restart")
    def _() -> object:
        a.supgang("service", "restart")
        return until("data carried", 90, lambda: carry(1024))


def removal_checks(plan: Plan, a: Account, b: Account) -> None:
    @plan.add("a masked unit is the owner's, and is not started")
    def _() -> object:
        a.supgang("service", "stop")
        # `mask` cannot replace a unit file in the same place, so move it as an owner would.
        path = f".config/systemd/user/{UNIT}"
        a.run("mv", path, "kept.unit")
        a.run("systemctl", "--user", "mask", UNIT)
        result = a.supgang("service", "start", ok=False)
        need(result.returncode, "a masked unit was started")
        a.run("systemctl", "--user", "unmask", UNIT)
        a.run("mv", "kept.unit", path)
        a.run("systemctl", "--user", "daemon-reload")
        a.supgang("service", "start")

    @plan.add("uninstall removes the service and keeps the identity")
    def _() -> object:
        node = a.json("status")["node_id"]
        a.supgang("service", "uninstall")
        a.setup("--uninstall")
        need(a.json("service", "status")["service"] == "not-installed", "still installed")
        need(not run(["pgrep", "-u", a.name, "-x", "supgang"], ok=False).stdout, "a process remains")
        left = root("find", f"{a.home}/.config/systemd", "-name", "*supgang*").strip()
        need(not left, f"the unit or its enablement remains: {left}")
        need(a.json("status")["node_id"] == node, "the identity changed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--disposable-machine", action="store_true", required=True,
                        help="Confirm that nobody uses this machine and that it is thrown away afterwards.")
    parser.add_argument("--program", type=Path, required=True, help="The supgang executable to install.")
    parser.add_argument("--second", type=Path, required=True, help="A second build, from another commit.")
    arguments = parser.parse_args()
    if not sys.platform.startswith("linux") or not Path("/run/systemd/system").is_dir():
        print("This acceptance needs a Linux machine that runs systemd.", file=sys.stderr)
        return 1
    for account in (A, B):
        if Path("/home", account).exists():
            print(f"/home/{account} exists already; this machine is not fresh.", file=sys.stderr)
            return 1
    with tempfile.TemporaryDirectory(prefix="supgang-accept-") as temporary, echo_server() as port:
        key = Path(temporary, "key")
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)])
        a, b = Account(A, key), Account(B, key)
        plan = Plan()
        service_checks(plan, a, arguments.second)
        setup_checks(plan, a)
        network_checks(plan, a, b, port)
        removal_checks(plan, a, b)
        try:
            for account in (a, b):
                account.add(arguments.program)
            passed = plan.run()
        finally:
            for account in (a, b):
                account.remove()
            for command in (["rm", "-f", "/etc/sudoers.d/sgaccept"], ["nft", "delete", "table", "inet", "sgaccept"],
                            ["ip", "link", "delete", LINK]):
                run(["sudo", "-n", *command], ok=False)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
