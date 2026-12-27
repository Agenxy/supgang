#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""Run the reviewed owner setup on this computer and one explicitly selected SSH peer. GPL-3.0-or-later.

Each computer gets the setup for its own operating system: the peer is asked
which one it runs, whatever this computer is.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import platform
import re
import shlex
import subprocess
import sys


SYSTEMS = {"Darwin": "macOS", "Linux": "Linux"}


class SetupFailure(RuntimeError):
    """A stage-specific error safe to display without private tool output."""


def ssh_command(peer: str, interactive: bool = False) -> list[str]:
    return ["/usr/bin/ssh", "-t" if interactive else "-T", "-o", "BatchMode=yes",
            "-o", "NumberOfPasswordPrompts=0", "-o", "ConnectionAttempts=1",
            "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=5",
            "-o", "ServerAliveCountMax=2", "-o", "StrictHostKeyChecking=yes", peer]


def check_connection(peer: str) -> str:
    """One read-only login attempt that asks which system the peer runs. Never submit a password or retry."""
    try:
        result = subprocess.run([*ssh_command(peer), "/usr/bin/uname -s"], capture_output=True,
                                text=True, timeout=15, check=False)
    except subprocess.TimeoutExpired:
        raise SetupFailure("The home peer did not complete its connection check within 15 seconds. "
                           "No setup started on either computer. Check that it is awake and reachable.") from None
    except OSError:
        raise SetupFailure("This laptop could not start its SSH client. No setup started on either computer.") from None
    if result.returncode == 0:
        system = result.stdout.strip()
        if system not in SYSTEMS:
            raise SetupFailure("The home peer did not say that it runs macOS or Linux, so there is no setup for it. "
                               "No setup started on either computer.")
        return system
    detail = result.stderr.lower()
    if "host key verification failed" in detail or "host identification has changed" in detail:
        reason = "The home peer's saved SSH identity could not be verified. Do not bypass this identity check."
    elif "connection closed" in detail or "connection reset" in detail:
        reason = ("The home peer closed the SSH connection before allowing commands to run. "
                  "No administrator password was requested or submitted. An account restriction or SSH service "
                  "problem may cause this; this message alone cannot distinguish them. "
                  "Check the selected account directly on the home computer before retrying.")
    elif "permission denied" in detail:
        reason = ("The home peer did not accept password-free SSH access for the selected account. "
                  "Restore access for that account; this script will not try another account or password.")
    elif "timed out" in detail or "no route" in detail or "connection refused" in detail:
        reason = "The home peer's SSH service is unreachable. Check its network connection and, on a Mac, its Remote Login setting."
    else:
        reason = f"The home peer's SSH connection check failed (exit {result.returncode}). Check its SSH service."
    raise SetupFailure(f"{reason}\nNo setup started on either computer. You can use --only local for this laptop.")


def run_step(command: list[str], label: str, remainder: str, apply: bool) -> None:
    # Inherit the terminal: passwords are read only by sudo, never by Python or a pipe.
    try:
        result = subprocess.run(command, check=False, timeout=900 if apply else 90)
    except subprocess.TimeoutExpired:
        raise SetupFailure(f"{label} exceeded its time limit. {remainder} "
                           "Some changes may have occurred; check service status before retrying.") from None
    except OSError:
        raise SetupFailure(f"{label} could not start its required local tool. {remainder}") from None
    if result.returncode:
        raise SetupFailure(f"{label} did not finish (exit {result.returncode}). {remainder} "
                           "Review the error immediately above. No automatic retry was attempted; "
                           "this step may have made changes before failing.")


def options_for(system: str, args: argparse.Namespace) -> list[str]:
    """The arguments of one computer's setup. Only the macOS setup knows a signing certificate."""
    options = ["--apply"] if args.apply else []
    if system != "Darwin":
        return options
    if args.certificate is None or args.certificate_sha256 is None:
        raise SetupFailure("Setting up a Mac needs --certificate and --certificate-sha256. No setup started.")
    return ["--trust-certificate", args.certificate, "--certificate-sha256", args.certificate_sha256, *options]


def remote_command(system: str, owner: str, options: list[str]) -> str:
    """The peer's command. Its runtime and script were already copied and hash-checked by deployment."""
    # SSH starts in the account's home directory, which need not be /home/OWNER on Linux.
    directory = f"/Users/{owner}/.local/share/supgang-owner-setup" if system == "Darwin" else ".local/share/supgang-owner-setup"
    script = "setup_macos.py" if system == "Darwin" else "setup_linux.py"
    return shlex.join([f"{directory}/uv", "run", "--offline", "--no-python-downloads", "--python", "/usr/bin/python3",
                       "--script", f"{directory}/{script}", *options])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, help="Explicit owner account and host for the second computer.")
    parser.add_argument("--certificate", help="Reviewed owner signing certificate fingerprint; needed for a Mac.")
    parser.add_argument("--certificate-sha256", help="Reviewed certificate SHA-256 fingerprint; needed for a Mac.")
    parser.add_argument("--apply", action="store_true", help="Perform setup; otherwise show both plans only.")
    parser.add_argument("--only", choices=("both", "local", "peer"), default="both",
                        help="Choose which computer to set up; default: both, home peer first.")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+@[a-zA-Z0-9.-]+", args.peer) or args.peer.startswith("-"):
        raise RuntimeError("Use an explicit SSH account and host.")
    if args.certificate is not None and not re.fullmatch(r"[0-9a-fA-F]{40}", args.certificate):
        raise RuntimeError("Use an exact signing certificate fingerprint.")
    if args.certificate_sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", args.certificate_sha256):
        raise RuntimeError("Use an exact SHA-256 certificate fingerprint.")
    owner = args.peer.split("@", 1)[0]
    if owner == "root":
        raise RuntimeError("The peer must use an ordinary owner account.")
    if args.apply and not sys.stdin.isatty():
        raise RuntimeError("Run this command in your Terminal so the operating system can ask for owner approval.")
    local = platform.system()
    if args.only != "peer":
        if local not in SYSTEMS:
            raise RuntimeError("This computer runs neither macOS nor Linux.")
        script = Path(__file__).with_name("setup_macos.py" if local == "Darwin" else "setup_linux.py").resolve()
        local_command = [sys.executable, str(script), *options_for(local, args)]
    if args.only != "local":
        print("Checking the home peer's SSH access first (no password, no setup changes).", flush=True)
        system = check_connection(args.peer)
        remote = remote_command(system, owner, options_for(system, args))
        print(f"The home peer runs {SYSTEMS[system]}.", flush=True)
        print(f"Home peer setup: any administrator password prompt is for account {owner} on the HOME PEER, "
              "not this laptop.", flush=True)
        remainder = "The laptop's setup has not started." if args.only == "both" else "Local setup was not selected."
        run_step([*ssh_command(args.peer, args.apply), remote], "Home peer setup", remainder, args.apply)
        print("Home peer setup completed." if args.apply else "Home peer preview passed.", flush=True)
    if args.only != "peer":
        print("Laptop setup: any administrator password prompt now belongs to THIS LAPTOP.", flush=True)
        remainder = ("The home peer's completed step is unchanged." if args.only == "both"
                     else "The home peer was not contacted.")
        run_step(local_command, "Laptop setup", remainder, args.apply)
        print("Laptop setup completed." if args.apply else "Laptop preview passed.", flush=True)
    if args.apply:
        print("Selected setup steps completed. Reboot, signed updates through the firewall, and "
              "outside-home connectivity still need separate tests.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Setup interrupted. A started step may have made changes; check service status before retrying.",
              file=sys.stderr)
        raise SystemExit(130) from None
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
        message = str(error) if isinstance(error, RuntimeError) else "A required local tool could not run. Setup is incomplete."
        print(message, file=sys.stderr)
        raise SystemExit(1) from None
