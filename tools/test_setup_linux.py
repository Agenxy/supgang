#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""Tests of the Linux owner setup against an imitation computer. GPL-3.0-or-later.

No test asks systemd, sudo or a firewall: tools/accept_linux_service.py does
that on a disposable machine.
"""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("setup_linux", Path(__file__).with_name("setup_linux.py"))
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


class FakeHost(setup.Host):
    """An imitation computer: systemd, ufw, firewalld and the service."""

    def __init__(self, home, linger=False, enabled=False, running=True, ufw=None, firewalld=None):
        self.uid = os.getuid()
        self.account = "member"
        self.home = home
        self.environment = {"HOME": str(home)}
        self.linger = linger
        self.enabled = enabled
        self.running = running
        self.hold = None
        self.masked = False
        self.ufw = ufw
        self.ufw_status = "active"
        self.zones = firewalld
        self.encrypted = None
        self.fail = None
        self.log = []

    def lingering(self):
        return self.linger

    def ufw_enabled(self):
        return self.ufw is not None

    def ufw_installed(self):
        return self.ufw is not None

    def firewalld_active(self):
        return self.zones is not None

    def has_user_manager(self):
        return True

    def encrypted_home(self):
        return self.encrypted

    def tpm_advice(self):
        return None

    def run(self, argv, admin=False):
        self.log.append((" ".join(argv), admin))
        if self.fail and self.fail in " ".join(argv):
            return 1, ""
        if argv[0].endswith("bin/supgang"):
            if argv[-1] == "start":
                self.running, self.hold = True, None
            elif argv[-1] == "stop":
                self.running = False
            return 0, json.dumps({"running": self.running, "hold": self.hold})
        if argv[0] == "loginctl":
            self.linger = argv[1] == "enable-linger"
        elif argv[:2] == ["systemctl", "--user"]:
            if argv[2] == "is-enabled":
                return 0, ("masked" if self.masked else "enabled" if self.enabled else "disabled") + "\n"
            self.enabled = argv[2] == "enable"
        elif argv[0] == "ufw":
            if argv[1] == "status":
                return 0, f"Status: {self.ufw_status}\n"
            if argv[1] == "show":
                return 0, "Added user rules (see 'ufw status' for running firewall):\n" + "\n".join(self.ufw) + "\n"
            if argv[1] == "allow":
                self.ufw.append(f"ufw allow {argv[2]} comment '{argv[4]}'")
            else:
                self.ufw = [rule for rule in self.ufw if not rule.startswith(f"ufw allow {argv[3]}")]
        elif argv[0] == "firewall-cmd":
            scope = "permanent" if "--permanent" in argv else "running"
            last = argv[-1]
            if last == "--get-default-zone":
                return 0, "public\n"
            if last == "--get-active-zones":
                return 0, "public (default)\n  interfaces: eth0\nwork\n  interfaces: wlan0\ndocker\n  interfaces: docker0\n"
            if last == "--list-ports":
                return 0, " ".join(self.zones[scope]) + "\n"
            port = last.split("=")[1]
            if last.startswith("--add-port"):
                self.zones[scope].append(port)
            else:
                self.zones[scope].remove(port)
        return 0, ""

    def facts(self):
        return (self.linger, self.enabled, None if self.ufw is None else list(self.ufw),
                None if self.zones is None else {scope: list(ports) for scope, ports in self.zones.items()})

    def admin(self):
        return [command for command, admin in self.log if admin]


class SetupLinuxTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix=".supgang-setup-linux-", dir=Path.home())
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name).resolve()
        program = self.home / ".local/lib/supgang/bin/supgang"
        program.parent.mkdir(parents=True)
        program.write_bytes(b"program")
        program.chmod(0o700)
        self.state = self.home / "sta te"
        self.unit = self.home / ".config/systemd/user/supgang.service"
        self.unit.parent.mkdir(parents=True)
        self.write_unit("")
        self.record = self.home / ".local/state/supgang-owner-setup/setup.json"

    def write_unit(self, options):
        program = self.home / ".local/lib/supgang/bin/supgang"
        self.unit.write_text(f'[Service]\nExecStart="{program}" --json --state-dir "{self.state}" supervise{options}\n',
                             encoding="utf-8")
        self.unit.chmod(0o600)

    def run_tool(self, host, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["setup_linux.py", *arguments]), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                setup.main(host)
            except setup.SetupError as error:
                return out.getvalue(), err.getvalue(), str(error)
        return out.getvalue(), err.getvalue(), None

    def test_a_dry_run_changes_nothing_and_never_asks_for_an_administrator(self):
        host = FakeHost(self.home, ufw=[])
        before = host.facts()
        out, _, error = self.run_tool(host)
        self.assertIsNone(error)
        self.assertEqual(host.facts(), before)
        self.assertEqual(host.admin(), [])
        self.assertFalse(self.record.parent.exists())
        for command in ("sudo loginctl enable-linger member", "systemctl --user enable supgang.service",
                        "sudo ufw allow 44330/udp"):
            self.assertIn(command, out)
        self.assertIn("Nothing was changed", out)

    def test_apply_then_uninstall_returns_to_the_start_for_each_firewall(self):
        for options in ({"ufw": ["ufw allow 22/tcp"]}, {"firewalld": {"running": ["22/tcp"], "permanent": []}}, {}):
            with self.subTest(options):
                host = FakeHost(self.home, **options)
                before = host.facts()
                _, _, error = self.run_tool(host, "--apply")
                self.assertIsNone(error)
                self.assertTrue(host.linger and host.enabled)
                self.assertNotEqual(host.facts(), before)
                self.assertEqual(stat.S_IMODE(self.record.stat().st_mode), 0o600)
                out, _, error = self.run_tool(host, "--uninstall")
                self.assertIsNone(error)
                self.assertEqual(host.facts(), before)
                self.assertFalse(self.record.exists())
                self.assertTrue(host.running, "uninstall removes setup, not the service")

    def test_a_second_apply_changes_nothing(self):
        host = FakeHost(self.home, ufw=[])
        self.run_tool(host, "--apply")
        facts, saved = host.facts(), self.record.read_bytes()
        out, _, error = self.run_tool(host, "--apply")
        self.assertIsNone(error)
        self.assertIn("nothing changed", out)
        self.assertEqual((host.facts(), self.record.read_bytes()), (facts, saved))

    def test_what_the_owner_had_already_set_is_never_undone(self):
        host = FakeHost(self.home, linger=True, enabled=True, ufw=["ufw allow 44330/udp"])
        before = host.facts()
        out, _, error = self.run_tool(host, "--apply")
        self.assertIsNone(error)
        self.assertIn("that rule is yours", out)
        self.assertFalse(self.record.exists())
        out, _, _ = self.run_tool(host, "--uninstall")
        self.assertIn("no change of its own", out)
        self.assertEqual(host.facts(), before)

    def test_only_lingering_was_on_and_it_stays_on_after_uninstall(self):
        host = FakeHost(self.home, linger=True)
        out, _, _ = self.run_tool(host)
        self.assertIn("did not turn it on and will leave it on", out)
        self.run_tool(host, "--apply")
        self.assertEqual(json.loads(self.record.read_text())["changes"], {"unit": {}})
        self.assertEqual(host.admin(), [])
        self.run_tool(host, "--uninstall")
        self.assertEqual((host.linger, host.enabled), (True, False))

    def test_a_failure_at_any_step_undoes_the_earlier_ones(self):
        for step in ("enable-linger", "--user enable", "ufw allow", "--add-port", "--permanent --zone=public --add-port",
                     "service start"):
            with self.subTest(step):
                host = FakeHost(self.home, running=False, ufw=[], firewalld={"running": [], "permanent": []})
                before = host.facts()
                host.fail = step
                _, err, error = self.run_tool(host, "--apply")
                self.assertEqual(error, "Nothing this run changed remains.")
                self.assertIn("Setup failed", err)
                self.assertEqual(host.facts(), before)
                self.assertFalse(self.record.exists())

    def test_a_change_that_cannot_be_undone_stays_recorded(self):
        host = FakeHost(self.home, ufw=[])
        host.fail = "disable-linger"
        self.run_tool(host, "--apply")
        _, _, error = self.run_tool(host, "--uninstall")
        self.assertIn("lingering", error)
        self.assertEqual(json.loads(self.record.read_text())["changes"], {"lingering": {}})
        host.fail = None
        self.assertIsNone(self.run_tool(host, "--uninstall")[2])
        self.assertFalse(host.linger)

    def test_an_owner_rule_that_names_the_port_is_left_alone(self):
        for rule in ("ufw deny 44330/udp", "ufw allow from 192.0.2.0/24 to any port 44330 proto udp"):
            host = FakeHost(self.home, ufw=[rule])
            out, _, error = self.run_tool(host, "--apply")
            self.assertIsNone(error)
            self.assertEqual(host.ufw, [rule])
            self.assertIn("rule of yours", out)
            self.run_tool(host, "--uninstall")
        host = FakeHost(self.home, ufw=["ufw allow 44330/udp"])
        self.record.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.record.write_text(json.dumps({"schema": setup.SCHEMA, "changes": {"ufw": {"port": 44330}}}))
        self.record.chmod(0o600)
        self.run_tool(host, "--uninstall")
        self.assertEqual(host.ufw, ["ufw allow 44330/udp"], "a rule without this tool's comment is the owner's")

    def test_a_wide_firewalld_opening_needs_no_new_one_and_other_zones_are_named(self):
        host = FakeHost(self.home, firewalld={"running": ["1025-65535/udp"], "permanent": ["1025-65535/udp"]})
        before = host.facts()[3]
        out, _, error = self.run_tool(host, "--apply")
        self.assertIsNone(error)
        self.assertEqual(host.facts()[3], before)
        self.assertIn("--zone=work", out)
        self.assertNotIn("--zone=docker", out)
        self.assertFalse(any("--reload" in command for command, _ in host.log))

    def test_without_an_active_firewall_no_rule_is_touched_and_the_fix_is_exact(self):
        host = FakeHost(self.home)
        out, _, error = self.run_tool(host, "--apply")
        self.assertIsNone(error)
        self.assertIn("udp dport 44330 accept", out)
        self.assertFalse(any(word in command for command, _ in host.log for word in ("nft", "iptables", "ufw", "firewall-cmd")))

    def test_ufw_that_is_enabled_only_in_its_file_gets_no_rule(self):
        host = FakeHost(self.home, ufw=[])
        host.ufw_status = "inactive"
        out, _, error = self.run_tool(host, "--apply")
        self.assertIsNone(error)
        self.assertEqual(host.ufw, [])
        self.assertIn("it was not turned on", out)

    def test_the_port_comes_from_the_endpoint_file_and_a_new_port_replaces_the_old_rule(self):
        host = FakeHost(self.home, ufw=[])
        self.run_tool(host, "--apply")
        endpoints = self.home / "end points.json"
        endpoints.write_text(json.dumps({"listen": "[::]:44999", "candidates": []}))
        endpoints.chmod(0o600)
        self.write_unit(f' --anchor --endpoints "{endpoints}"')
        out, _, error = self.run_tool(host, "--apply")
        self.assertIsNone(error)
        self.assertEqual(host.ufw, [f"ufw allow 44999/udp comment '{setup.COMMENT}'"])
        self.assertNotIn("[::]", out)

    def test_a_hold_or_a_mask_is_the_owners_and_stops_setup_before_any_unit_change(self):
        for attribute, value, words in (("hold", {"reason": "moving"}, "hold"), ("masked", True, "unmask")):
            host = FakeHost(self.home, linger=True, running=False)
            setattr(host, attribute, value)
            _, err, error = self.run_tool(host, "--apply")
            self.assertIn(words, err)
            self.assertIsNotNone(error)
            self.assertEqual((host.enabled, host.running), (False, False))

    def test_a_home_that_unlocks_at_login_gets_no_lingering(self):
        host = FakeHost(self.home)
        host.encrypted = "it uses fscrypt"
        out, _, error = self.run_tool(host, "--apply")
        self.assertIsNone(error)
        self.assertFalse(host.linger)
        self.assertTrue(host.enabled)
        self.assertIn("nothing can start before that login", out)
        self.assertIn("starts at your next login", out)
        host.linger = True
        self.assertIn("sudo loginctl disable-linger member", self.run_tool(host)[0])

    def test_stop_keeps_the_service_stopped_and_apply_brings_it_back(self):
        host = FakeHost(self.home, ufw=[])
        self.run_tool(host, "--apply")
        self.run_tool(host, "--stop")
        self.assertEqual((host.running, host.enabled, host.linger), (False, False, True))
        self.assertIsNone(self.run_tool(host, "--apply")[2])
        self.assertEqual((host.running, host.enabled), (True, True))

    def test_uninstall_works_after_the_service_is_gone(self):
        host = FakeHost(self.home, ufw=[])
        self.run_tool(host, "--apply")
        self.unit.unlink()
        self.assertIsNone(self.run_tool(host, "--uninstall")[2])
        self.assertEqual((host.linger, host.ufw), (False, []))
        self.assertIn("service install", self.run_tool(host)[2])

    def test_a_foreign_unit_or_a_damaged_record_is_refused(self):
        host = FakeHost(self.home)
        for text in ("[Service]\nExecStart=/tmp/other supervise\n", "[Service]\n",
                     self.unit.read_text() + "ExecStart=/tmp/other\n"):
            self.unit.write_text(text)
            self.assertIn("not one that", self.run_tool(host, "--apply")[2])
        self.write_unit("")
        self.record.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        for changes in ({"other": {}}, {"ufw": {"port": 0}}, {"ufw": {"port": "44330; id"}}, {"unit": {"x": 1}},
                        {"firewalld": {"port": 44330, "zone": "--panic-on"}}, {"firewalld": {"port": 44330, "zone": "a b"}}):
            self.record.write_text(json.dumps({"schema": setup.SCHEMA, "changes": changes}))
            self.record.chmod(0o600)
            self.assertIn("cannot tell", self.run_tool(host, "--uninstall")[2])
        self.assertEqual(host.admin(), [])

    def test_unit_words_undo_supgangs_own_escaping(self):
        words = setup.unit_words(r'"/home/a b/x" --json --state-dir "/home/$$A/%%b/\"q\"\\z" supervise')
        self.assertEqual(words, ["/home/a b/x", "--json", "--state-dir", '/home/$A/%b/"q"\\z', "supervise"])

    def test_the_real_host_shows_sudo_the_exact_command_and_bounds_it(self):
        host = FakeHost(self.home)
        with patch.object(setup.Host, "tool", side_effect=lambda name: f"/usr/bin/{name}"), \
             patch.object(setup.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"")) as run:
            setup.Host.run(host, ["loginctl", "enable-linger", "member"], admin=True)
            command = run.call_args.args[0]
            self.assertEqual(command[0], "/usr/bin/sudo")
            self.assertEqual(command[-4:], ["--", "/usr/bin/loginctl", "enable-linger", "member"])
            self.assertEqual(run.call_args.kwargs["timeout"], setup.SUDO_SECONDS)
            run.side_effect = subprocess.TimeoutExpired("sudo", 1)
            with self.assertRaisesRegex(setup.SetupError, "time limit"):
                setup.Host.run(host, ["ufw", "show", "added"], admin=True)

    def test_root_and_other_systems_are_refused(self):
        for platform, uid, words in (("darwin", 501, "setup_macos.py"), ("linux", 0, "without sudo")):
            with patch.object(sys, "argv", ["setup_linux.py"]), patch.object(sys, "platform", platform), \
                 patch.object(setup.os, "getuid", return_value=uid):
                with self.assertRaisesRegex(setup.SetupError, words):
                    setup.main()


if __name__ == "__main__":
    unittest.main()
