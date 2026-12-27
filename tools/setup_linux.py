#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""Review and apply Supgang start at boot and its firewall opening on Linux.

GPL-3.0-or-later. Run it as the account that uses Supgang, without sudo. Without
an option it only prints the plan. With --apply it enables the installed systemd
user unit, turns on lingering so that the unit starts before login, and allows
Supgang's own UDP port in ufw or firewalld when one of them is active. It never
turns a firewall on, and never touches nftables or iptables rules. Every change
it makes is recorded, and --uninstall undoes those changes and no others. The
commands that need an administrator are printed before sudo is asked; the
password prompt belongs to sudo, and this program never reads it.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import grp
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time

UNIT = "supgang.service"
DEFAULT_PORT = 44330
COMMENT = "Supgang setup_linux.py"
SCHEMA = "supgang.linux-setup/v1"
MAX_FILE = 32 * 1024
MAX_OUTPUT = 256 * 1024
# Supgang waits up to 30 seconds for the service to answer after a start.
COMMAND_SECONDS = 60
# An owner may have to find the administrator password.
SUDO_SECONDS = 300
READY_SECONDS = 60
SYSTEM_DIRECTORIES = ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/run/current-system/sw/bin")
CHANGES = ("lingering", "unit", "ufw", "firewalld", "firewalld-permanent")
ZONE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}")


class SetupError(RuntimeError):
    """A failure whose text is safe to show."""


class Host:
    """Everything this tool reads from or asks of the computer."""

    def __init__(self) -> None:
        self.uid = os.getuid()
        self.account = pwd.getpwuid(self.uid).pw_name
        self.home = Path.home()
        runtime = Path(f"/run/user/{self.uid}")
        self.environment = {"HOME": str(self.home), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C",
                            "USER": self.account, "LOGNAME": self.account}
        for name in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "SUDO_ASKPASS"):
            if os.environ.get(name):
                self.environment[name] = os.environ[name]
        self.environment.setdefault("XDG_RUNTIME_DIR", str(runtime))

    @staticmethod
    def tool(name: str) -> str | None:
        """An operating-system program, never one found through the owner's PATH."""
        for directory in SYSTEM_DIRECTORIES:
            path = Path(directory) / name
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
        return None

    def run(self, argv: list[str], admin: bool = False) -> tuple[int, str]:
        """Run one command within a time limit; return its exit status and standard output."""
        program = argv[0] if argv[0].startswith("/") else self.tool(argv[0])
        if program is None:
            return 127, ""
        command = [program, *argv[1:]]
        if admin:
            sudo = self.tool("sudo")
            if sudo is None:
                raise SetupError("sudo is not installed; ask an administrator to run the command shown above, "
                                 "then run this again.")
            command = [sudo, "-p", "Administrator password for %p on %h: ", "--", *command]
        try:
            # sudo prompts on the terminal itself; standard error stays visible for its messages.
            result = subprocess.run(command, env=self.environment, stdin=None if admin else subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=None if admin else subprocess.DEVNULL,
                                    timeout=SUDO_SECONDS if admin else COMMAND_SECONDS, check=False)
        except subprocess.TimeoutExpired:
            raise SetupError(f"{Path(program).name} did not finish within its time limit.") from None
        return result.returncode, result.stdout[:MAX_OUTPUT].decode("utf-8", errors="replace")

    def lingering(self) -> bool:
        return Path("/var/lib/systemd/linger", self.account).exists()

    def ufw_enabled(self) -> bool:
        """What ufw's world-readable settings say; no administrator is needed. Fedora's package says yes
        before ufw ever ran, so only `ufw status` tells whether it filters."""
        try:
            text = Path("/etc/ufw/ufw.conf").read_text(encoding="utf-8")[:MAX_FILE]
        except (OSError, UnicodeError):
            return False
        return self.tool("ufw") is not None and re.search(r"(?mi)^\s*ENABLED\s*=\s*[\"']?yes\b", text) is not None

    def ufw_installed(self) -> bool:
        return self.tool("ufw") is not None

    def firewalld_active(self) -> bool:
        return self.tool("firewall-cmd") is not None and self.run(["systemctl", "is-active", "--quiet", "firewalld.service"])[0] == 0

    def has_user_manager(self) -> bool:
        return Path(self.environment["XDG_RUNTIME_DIR"], "systemd/private").exists()

    def encrypted_home(self) -> str | None:
        """Why this home seems to unlock only at login, or None."""
        homes = self.home.parent
        if any(Path(f"{homes / self.account}{suffix}").exists() for suffix in (".home", ".homedir")):
            return "systemd-homed manages it"
        if (homes / ".ecryptfs" / self.account).exists():
            return "it uses eCryptfs"
        try:
            descriptor = os.open(self.home, os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            return None
        try:
            # FS_IOC_GET_ENCRYPTION_POLICY_EX: a policy is present only on an fscrypt directory.
            fcntl.ioctl(descriptor, 0xC0096616, bytearray((24).to_bytes(8, sys.byteorder) + bytes(24)))
            return "it uses fscrypt"
        except OSError as error:
            # EOVERFLOW: a policy exists, in a newer form than this program knows.
            return "it uses fscrypt" if error.errno == errno.EOVERFLOW else None
        finally:
            os.close(descriptor)

    def tpm_advice(self) -> str | None:
        device = Path("/dev/tpmrm0")
        try:
            metadata = device.stat()
        except OSError:
            return None
        if os.access(device, os.R_OK | os.W_OK):
            return None
        fix = "ask an administrator which group may use it"
        if metadata.st_gid != 0 and metadata.st_mode & 0o060 == 0o060:
            try:
                fix = f"sudo usermod -aG {grp.getgrgid(metadata.st_gid).gr_name} {self.account}, then restart the computer"
            except KeyError:
                pass
        return ("This computer has a TPM that this account may not use. Supgang runs without it; its device key is "
                f"an owner-only file. To allow it: {fix}. This tool does not change groups.")


def owner_file(path: Path, uid: int, private: bool = False) -> bytes:
    """Read a small regular file of the owner's, without following a final symlink."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        metadata = os.fstat(source.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != uid
                or metadata.st_mode & (0o077 if private else 0o022)):
            raise SetupError(f"{path.name} has unsafe ownership or permissions.")
        data = source.read(MAX_FILE + 1)
    if not data or len(data) > MAX_FILE:
        raise SetupError(f"{path.name} is empty or too large.")
    return data


def unit_words(line: str) -> list[str]:
    """The arguments of an ExecStart line as Supgang writes it."""
    words = []
    for quoted, plain in re.findall(r'"((?:[^"\\]|\\.)*)"|(\S+)', line):
        word = re.sub(r"\\(.)", r"\1", quoted) if quoted else plain
        words.append(word.replace("%%", "%").replace("$$", "$"))
    return words


class Service:
    """The installed unit: which program it runs, on which state and port."""

    def __init__(self, host: Host, definition: Path) -> None:
        text = owner_file(definition, host.uid).decode("utf-8")
        lines = [line[len("ExecStart="):] for line in text.splitlines() if line.startswith("ExecStart=")]
        words = unit_words(lines[0]) if len(lines) == 1 else []
        self.program = host.home / ".local/lib/supgang/bin/supgang"
        if words[:3] != [str(self.program), "--json", "--state-dir"] or words[4:5] != ["supervise"]:
            raise SetupError("The installed unit is not one that `supgang service install` writes.")
        self.state = Path(words[3])
        options = words[5:]
        self.port = DEFAULT_PORT
        if "--endpoints" in options:
            position = options.index("--endpoints")
            if position + 1 >= len(options):
                raise SetupError("The installed unit has an incomplete endpoint setting.")
            document = json.loads(owner_file(Path(options[position + 1]), host.uid, private=True))
            port = str(document.get("listen", "")).rpartition(":")[2]
            if not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) < 65536:
                raise SetupError("The endpoint file names no usable port.")
            self.port = int(port)
        metadata = os.lstat(self.program)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != host.uid or metadata.st_mode & 0o077:
            raise SetupError("The installed program has unsafe ownership or permissions.")
        self.host = host

    def status(self) -> dict[str, object]:
        code, text = self.host.run([str(self.program), "--json", "--state-dir", str(self.state), "service", "status"])
        try:
            value = json.loads(text)
        except json.JSONDecodeError:
            value = {}
        if code or not isinstance(value, dict):
            raise SetupError("`supgang service status` failed; run it and follow its message first.")
        return value

    def command(self, *words: str) -> None:
        code, text = self.host.run([str(self.program), "--json", "--state-dir", str(self.state), "service", *words])
        if code:
            try:
                reason = str(json.loads(text).get("error", ""))[:500]
            except (json.JSONDecodeError, AttributeError):
                reason = ""
            raise SetupError(f"`supgang service {' '.join(words)}` did not finish. {reason}")


def definition_path(host: Host) -> Path:
    return Path(host.environment.get("XDG_CONFIG_HOME") or host.home / ".config") / "systemd/user" / UNIT


class Record:
    """The changes this tool made and has not undone, in the owner's own state."""

    def __init__(self, host: Host) -> None:
        self.directory = host.home / ".local/state/supgang-owner-setup"
        self.path = self.directory / "setup.json"
        self.host = host
        self.changes: dict[str, dict[str, object]] = {}
        try:
            value = json.loads(owner_file(self.path, host.uid, private=True))
        except FileNotFoundError:
            return
        except ValueError:
            raise SetupError(f"{self.path} is damaged; this tool cannot tell what it changed.") from None
        changes = value.get("changes") if isinstance(value, dict) and value.get("schema") == SCHEMA else None
        if not isinstance(changes, dict) or any(name not in CHANGES or not valid_change(name, detail)
                                                for name, detail in changes.items()):
            raise SetupError(f"{self.path} is damaged or from another version; this tool cannot tell what it changed.")
        self.changes = changes

    def lock(self) -> int:
        for directory in (self.host.home / ".local", self.host.home / ".local/state", self.directory):
            directory.mkdir(mode=0o700, exist_ok=True)
        metadata = os.lstat(self.directory)
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != self.host.uid or metadata.st_mode & 0o077:
            raise SetupError(f"{self.directory} must be a directory that only you can open.")
        descriptor = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(descriptor)
            raise SetupError("Another Supgang setup is already running for this account.") from None
        return descriptor

    def save(self) -> None:
        if not self.changes:
            self.path.unlink(missing_ok=True)
            return
        descriptor, temporary = tempfile.mkstemp(prefix=".setup-", dir=self.directory)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as sink:
                json.dump({"schema": SCHEMA, "changes": self.changes}, sink, sort_keys=True)
                sink.write("\n")
                sink.flush()
                os.fsync(sink.fileno())
            os.replace(temporary, self.path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise


def valid_change(name: str, detail: object) -> bool:
    if not isinstance(detail, dict):
        return False
    if name in ("lingering", "unit"):
        return detail == {}
    port = detail.get("port")
    if type(port) is not int or not 0 < port < 65536:
        return False
    if name == "ufw":
        return set(detail) == {"port"}
    return set(detail) == {"port", "zone"} and isinstance(detail["zone"], str) and ZONE.fullmatch(detail["zone"]) is not None


def commands(host: Host, name: str, detail: dict[str, object]) -> tuple[list[str], list[str], bool]:
    """How a change is made and undone, and whether that needs an administrator."""
    if name == "lingering":
        return ["loginctl", "enable-linger", host.account], ["loginctl", "disable-linger", host.account], True
    if name == "unit":
        return ["systemctl", "--user", "enable", UNIT], ["systemctl", "--user", "disable", UNIT], False
    port = f"{detail['port']}/udp"
    if name == "ufw":
        return ["ufw", "allow", port, "comment", COMMENT], ["ufw", "delete", "allow", port], True
    scope = ["--permanent"] if name == "firewalld-permanent" else []
    base = ["firewall-cmd", *scope, f"--zone={detail['zone']}"]
    return [*base, f"--add-port={port}"], [*base, f"--remove-port={port}"], True


def shown(argv: list[str], admin: bool) -> str:
    return ("sudo " if admin else "") + shlex.join(argv)


def execute(host: Host, argv: list[str], admin: bool) -> str:
    print(f"  {shown(argv, admin)}", flush=True)
    code, text = host.run(argv, admin)
    if code:
        raise SetupError(f"`{shown(argv, admin)}` did not finish (exit {code}).")
    return text


def ufw_active(host: Host) -> bool:
    return host.ufw_enabled() and execute(host, ["ufw", "status"], True).startswith("Status: active")


def ufw_rules(host: Host, port: int) -> list[str]:
    """The rules added to ufw that name this port, as `ufw show added` prints them."""
    return [line.strip() for line in execute(host, ["ufw", "show", "added"], True).splitlines()
            if line.startswith("ufw ") and re.search(rf"(?<![0-9]){port}(?![0-9])", line.split(" comment ")[0])]


def ufw_change(host: Host, port: int, recorded: bool) -> tuple[bool, str | None]:
    """Whether a rule is wanted, and what to tell the owner instead."""
    rules = ufw_rules(host, port)
    plain = [rule.split(" comment ")[0] for rule in rules]
    if any(rule in (f"ufw allow {port}/udp", f"ufw allow {port}") for rule in plain):
        return False, None if recorded else f"ufw already allows UDP port {port}; that rule is yours and stays."
    if rules:
        return False, (f"ufw already has a rule of yours that names port {port}, so nothing was added. To let other "
                       f"computers reach Supgang, review it and run: sudo ufw allow {port}/udp")
    return True, None


def ports_include(text: str, port: int) -> bool:
    for word in text.split():
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?/udp", word)
        if match and int(match[1]) <= port <= int(match[2] or match[1]):
            return True
    return False


def firewalld_changes(host: Host, port: int) -> tuple[dict[str, dict[str, object]], list[str]]:
    zone = execute(host, ["firewall-cmd", "--get-default-zone"], True).strip()
    if not ZONE.fullmatch(zone):
        raise SetupError("firewalld did not name its default zone.")
    changes: dict[str, dict[str, object]] = {}
    for name, scope in (("firewalld", []), ("firewalld-permanent", ["--permanent"])):
        if not ports_include(execute(host, ["firewall-cmd", *scope, f"--zone={zone}", "--list-ports"], True), port):
            changes[name] = {"port": port, "zone": zone}
    active = execute(host, ["firewall-cmd", "--get-active-zones"], True)
    others = [line.split()[0] for line in active.splitlines()
              if line and not line[0].isspace() and ZONE.fullmatch(line.split()[0]) and line.split()[0] != zone]
    notes = [f"Only firewalld's default zone, {zone}, is handled. Zone {other} is also in use; to allow Supgang there: "
             f"sudo firewall-cmd --permanent --zone={other} --add-port={port}/udp, and the same without --permanent."
             for other in others[:8] if other not in ("docker", "libvirt", "trusted")]
    return changes, notes


def no_firewall_note(host: Host, port: int) -> str:
    installed = ("ufw is installed but not active; it was not turned on. If you turn it on later, run this again. "
                 if host.ufw_installed() else "Neither ufw nor firewalld is active. ")
    return (installed + "No firewall was changed. If this computer filters with its own nftables or iptables rules, look at "
            "them with `sudo nft list ruleset`. Only if a chain with `hook input` drops or rejects by default, let "
            f"Supgang in with: sudo nft insert rule FAMILY TABLE CHAIN udp dport {port} accept (use the names that "
            "listing shows), and add the same rule to the file your rules are loaded from.")


def boot_note(host: Host) -> str | None:
    reason = host.encrypted_home()
    if reason is None:
        return ("With lingering, Supgang starts at boot, before anyone logs in. If the whole disk is encrypted, boot itself "
                "waits for its passphrase first.")
    if host.lingering():
        return (f"Your home directory seems to unlock only when you log in ({reason}), but lingering is already on. Your "
                "systemd instance then starts at boot without Supgang's unit, and a login may not start Supgang. If nothing "
                f"else needs lingering, turn it off: sudo loginctl disable-linger {host.account}")
    return (f"Your home directory seems to unlock only when you log in ({reason}). Supgang's program, unit and keys are in "
            "it, so nothing can start before that login. Lingering is not turned on: it would start your systemd "
            "instance at boot without the unit, and the login would then not start Supgang either.")


def undo(host: Host, record: Record, name: str) -> None:
    """Undo one recorded change if it is still in place, then forget it."""
    detail = record.changes[name]
    _, reverse, admin = commands(host, name, detail)
    if name == "lingering":
        present = host.lingering()
    elif name == "unit":
        present = host.run(["systemctl", "--user", "is-enabled", UNIT])[1].strip() == "enabled"
    elif name == "ufw":
        present = any(rule.split(" comment ")[0] == f"ufw allow {detail['port']}/udp" and COMMENT in rule
                      for rule in ufw_rules(host, int(str(detail["port"]))))
    else:
        scope = ["--permanent"] if name == "firewalld-permanent" else []
        # firewalld's running rules exist only while it runs; its saved ones stay.
        if name == "firewalld" and not host.firewalld_active():
            present = False
        else:
            query = ["firewall-cmd", *scope, f"--zone={detail['zone']}", "--list-ports"]
            present = f"{detail['port']}/udp" in execute(host, query, True).split()
    if present:
        execute(host, reverse, admin)
    else:
        print(f"  {name}: already undone.", flush=True)
    del record.changes[name]
    record.save()


def make(host: Host, record: Record, name: str, detail: dict[str, object], made: list[str]) -> None:
    """Record a change, then make it, so that an interruption leaves it known."""
    if name in record.changes:
        if record.changes[name] == detail:
            # Recorded, but undone by someone else since, or interrupted before it took effect.
            pass
        else:
            undo(host, record, name)
    record.changes[name] = detail
    record.save()
    made.append(name)
    forward, _, admin = commands(host, name, detail)
    execute(host, forward, admin)


def is_enabled(host: Host) -> str:
    return host.run(["systemctl", "--user", "is-enabled", UNIT])[1].strip()


def wait_for_manager(host: Host) -> None:
    deadline = time.monotonic() + READY_SECONDS
    while not host.has_user_manager():
        if time.monotonic() >= deadline:
            raise SetupError("Your systemd user instance did not start.")
        time.sleep(0.5)


def apply(host: Host, service: Service, record: Record) -> None:
    made: list[str] = []
    notes: list[str] = []
    try:
        print("Running:", flush=True)
        if not host.lingering() and host.encrypted_home() is None:
            make(host, record, "lingering", {}, made)
            if not host.lingering():
                raise SetupError("systemd did not turn on lingering.")
        wait_for_manager(host)
        enabled = is_enabled(host)
        if enabled.startswith("masked"):
            raise SetupError(f"You masked the unit. Allow it first: systemctl --user unmask {UNIT}")
        if service.status().get("hold"):
            raise SetupError("You stopped Supgang with a hold. End it first: supgang service start")
        if enabled != "enabled":
            make(host, record, "unit", {}, made)
            if is_enabled(host) != "enabled":
                raise SetupError("systemd did not enable the unit.")
        ufw, firewalld = ufw_active(host), host.firewalld_active()
        if ufw:
            wanted, note = ufw_change(host, service.port, record.changes.get("ufw") == {"port": service.port})
            notes += [note] if note else []
            if wanted:
                make(host, record, "ufw", {"port": service.port}, made)
            elif record.changes.get("ufw", {"port": service.port}) != {"port": service.port}:
                undo(host, record, "ufw")
        if firewalld:
            changes, more = firewalld_changes(host, service.port)
            notes += more
            for name, detail in changes.items():
                make(host, record, name, detail, made)
        if not (ufw or firewalld):
            notes.append(no_firewall_note(host, service.port))
        if not service.status().get("running"):
            print("  supgang service start", flush=True)
            service.command("start")
        if not service.status().get("running"):
            raise SetupError("Supgang is not running after setup.")
    except (SetupError, OSError, ValueError, KeyboardInterrupt) as failure:
        print(f"Setup failed: {failure or 'interrupted'}", file=sys.stderr, flush=True)
        if made:
            print("Undoing what this run changed:", file=sys.stderr, flush=True)
        kept = []
        for name in reversed(made):
            try:
                undo(host, record, name)
            except (SetupError, OSError, KeyboardInterrupt) as problem:
                kept.append(name)
                print(f"  could not undo {name}: {problem}", file=sys.stderr, flush=True)
        if kept:
            raise SetupError(f"These changes remain and are recorded: {', '.join(kept)}. "
                             "Run this tool with --uninstall to undo them.") from None
        raise SetupError("Nothing this run changed remains.") from None
    print("Supgang is running and starts again by itself." if host.lingering()
          else "Supgang is running and starts at your next login.")
    for note in notes:
        print(f"Note: {note}")
    if not made:
        print("Everything was already set up; nothing changed.")
    print("A restart of this computer and a connection from another network still need their own test.")


def stop(host: Host, service: Service | None) -> None:
    print("Running:", flush=True)
    if is_enabled(host) == "enabled":
        execute(host, ["systemctl", "--user", "disable", UNIT], False)
    if service is not None:
        print("  supgang service stop", flush=True)
        service.command("stop")
    print("Supgang is stopped and stays stopped across restarts. Lingering and firewall openings are unchanged. "
          "Use --apply to start it again. Identity and peer history are kept.")


def uninstall(host: Host, record: Record) -> None:
    if not record.changes:
        print("This tool has no change of its own to undo on this computer.")
        return
    print("Running:", flush=True)
    failed = []
    for name in [name for name in reversed(CHANGES) if name in record.changes]:
        try:
            undo(host, record, name)
        except (SetupError, OSError) as problem:
            failed.append(name)
            print(f"  could not undo {name}: {problem}", file=sys.stderr, flush=True)
    if failed:
        raise SetupError(f"Still recorded, not undone: {', '.join(failed)}. Run --uninstall again.")
    print("Undid what this tool changed. Supgang itself, its identity and peer history are kept, and it keeps running "
          "if it was. To remove the service: supgang service uninstall")


def plan(host: Host, service: Service, record: Record) -> None:
    """Print what --apply would do, using only what an ordinary account can read."""
    print(f"Plan for account {host.account}, UDP port {service.port}:")
    steps: list[tuple[str, dict[str, object], str]] = []
    if host.lingering():
        print("- Lingering is already on" + (" (this tool turned it on)." if "lingering" in record.changes
                                              else "; this tool did not turn it on and will leave it on."))
    elif host.encrypted_home() is None:
        steps.append(("lingering", {}, "Start your systemd instance at boot, before login"))
    enabled = is_enabled(host) if host.has_user_manager() else "unknown"
    if enabled == "enabled":
        print("- The unit is already enabled.")
    else:
        steps.append(("unit", {}, "Start Supgang whenever that instance starts"))
    if host.ufw_enabled():
        steps.append(("ufw", {"port": service.port}, "If `sudo ufw status` says active, allow Supgang's port, unless a rule already names it"))
    if host.firewalld_active():
        for name in ("firewalld", "firewalld-permanent"):
            steps.append((name, {"port": service.port, "zone": "DEFAULT-ZONE"},
                          "Allow Supgang's port in firewalld's default zone, unless it is already allowed"))
    for name, detail, why in steps:
        forward, _, admin = commands(host, name, detail)
        print(f"- {why}:\n    {shown(forward, admin)}")
    if not (host.ufw_enabled() or host.firewalld_active()):
        print(f"- {no_firewall_note(host, service.port)}")
    if host.ufw_enabled():
        print("- To see existing rules first: sudo ufw show added")
    if host.firewalld_active():
        print("- To see existing openings first: sudo firewall-cmd --get-default-zone, --list-ports and --get-active-zones")


def advice(host: Host) -> None:
    for note in (boot_note(host), host.tpm_advice()):
        if note:
            print(f"Note: {note}")
    if not any(Path(directory, "supgang").exists() for directory in os.environ.get("PATH", "").split(os.pathsep) if directory):
        print("Note: `supgang` is not on this shell's PATH, which is usual over SSH; "
              f"call it as {host.home / '.local/bin/supgang'}.")


def main(host: Host | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--apply", action="store_true", help="Start Supgang at boot and open its port in an active firewall.")
    actions.add_argument("--stop", action="store_true", help="Stop Supgang and keep it stopped across restarts.")
    actions.add_argument("--uninstall", action="store_true", help="Undo the changes this tool made, and only those.")
    args = parser.parse_args()
    if host is None:
        if not sys.platform.startswith("linux"):
            raise SetupError("This setup tool is for Linux; on macOS use tools/setup_macos.py.")
        if os.getuid() == 0:
            raise SetupError("Run this as the account that uses Supgang, without sudo; it asks for sudo itself.")
        if not Path("/run/systemd/system").is_dir():
            raise SetupError("This computer does not run systemd, which Supgang's Linux service needs.")
        host = Host()
    definition = definition_path(host)
    installed = os.path.lexists(definition)
    if not installed and not (args.stop or args.uninstall):
        raise SetupError("Supgang is not installed as a service here. First run: "
                         f"{host.home / '.local/bin/supgang'} service install")
    if not (args.apply or args.stop or args.uninstall):
        plan(host, Service(host, definition), Record(host))
        advice(host)
        print("Nothing was changed. Add --apply to do this.")
        return
    record = Record(host)
    descriptor = record.lock()
    try:
        # Read again under the lock: another run may just have finished.
        record = Record(host)
        if args.stop:
            stop(host, Service(host, definition) if installed else None)
        elif args.uninstall:
            uninstall(host, record)
        else:
            apply(host, Service(host, definition), record)
            advice(host)
    finally:
        os.close(descriptor)


if __name__ == "__main__":
    try:
        main()
    except SetupError as error:
        print(f"Supgang setup stopped: {error} Your identity is kept.", file=sys.stderr)
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        print("Supgang setup was interrupted. Your identity is kept.", file=sys.stderr)
        raise SystemExit(130) from None
    except (OSError, ValueError, KeyError):
        print("Supgang setup stopped because a file or system tool could not be read. Your identity is kept.", file=sys.stderr)
        raise SystemExit(1) from None
