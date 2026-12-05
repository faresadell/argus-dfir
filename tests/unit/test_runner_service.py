"""Engine runner service packaging: configuration validation, heartbeat/readiness, instance lock, sd_notify, the systemd unit and the installer.
STATIC = reads files, no systemd service is started (this host runs no systemd manager). REAL = real kernel facility (flock, AF_UNIX socket,
`systemd-analyze` binary). Nothing here starts, enables or stops a service; that was NOT run."""
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "packages" / "core"), str(ROOT / "services" / "runner")]
from argus_core.errors import ConfigError  # noqa: E402
from argus_runner import service as rs  # noqa: E402

UNIT = ROOT / "deploy" / "systemd" / "argus-engine-runner.service"
INSTALL = ROOT / "scripts" / "install_engine_runner.sh"


def unit_directives(text):
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line and not line.startswith("["):
            k, v = line.split("=", 1)
            out.setdefault(k, []).append(v)
    return out


class Env(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = self.tmp / "run"
        self.state.mkdir(mode=0o755)
        self.pw = self.tmp / "pw"
        self.pw.write_text("correct horse battery staple\n")
        self.pw.chmod(0o400)
        self.env = {"ARGUS_ENV": "development", "ARGUS_DATA_DIR": str(self.tmp / "data"), "ARGUS_AUTH": "session",
                    "ARGUS_RUNNER_USERNAME": "svc-engine", "ARGUS_RUNNER_PASSWORD_FILE": str(self.pw), "ARGUS_RUNNER_STATE_DIR": str(self.state)}


class Settings(Env):
    def test_valid_configuration_loads_with_documented_defaults(self):
        s = rs.load_settings(self.env)
        self.assertEqual((s.username, s.max_requests, s.idle_poll_s, s.drain_s, s.lease_s), ("svc-engine", 2, 1.0, 30.0, 60.0))

    def test_every_problem_is_reported_at_once_and_secrets_never_appear(self):
        e = dict(self.env, ARGUS_AUTH="none", ARGUS_RUNNER_MAX_REQUESTS="99", ARGUS_RUNNER_DRAIN_S="500", ARGUS_RUNNER_LEASE_S="1",
                 ARGUS_RUNNER_IDLE_POLL_S="x")
        del e["ARGUS_RUNNER_USERNAME"]
        with self.assertRaises(ConfigError) as cm:
            rs.load_settings(e)
        m = str(cm.exception)
        for needle in ("ARGUS_AUTH=session", "ARGUS_RUNNER_USERNAME", "ARGUS_RUNNER_MAX_REQUESTS", "ARGUS_RUNNER_DRAIN_S", "ARGUS_RUNNER_LEASE_S",
                       "ARGUS_RUNNER_IDLE_POLL_S"):
            self.assertIn(needle, m)
        self.assertNotIn("correct horse", m)

    def test_development_identities_are_refused(self):
        with self.assertRaises(ConfigError):
            rs.load_settings(dict(self.env, ARGUS_AUTH="none"))

    def test_password_file_rules(self):
        self.pw.chmod(0o640)
        with self.assertRaisesRegex(ConfigError, "group/other"):
            rs.load_settings(self.env)
        self.pw.chmod(0o400)
        with self.assertRaisesRegex(ConfigError, "ARGUS_RUNNER_PASSWORD is not supported"):
            rs.load_settings(dict(self.env, ARGUS_RUNNER_PASSWORD="x"))
        with self.assertRaisesRegex(ConfigError, "cannot stat"):
            rs.load_settings(dict(self.env, ARGUS_RUNNER_PASSWORD_FILE=str(self.tmp / "absent")))
        e = dict(self.env)
        del e["ARGUS_RUNNER_PASSWORD_FILE"]
        with self.assertRaisesRegex(ConfigError, "ARGUS_RUNNER_PASSWORD_FILE is required"):
            rs.load_settings(e)

    def test_state_directory_rules(self):
        self.state.chmod(0o777)
        with self.assertRaisesRegex(ConfigError, "group/other writable"):
            rs.load_settings(self.env)
        self.state.chmod(0o755)
        e = dict(self.env)
        del e["ARGUS_RUNNER_STATE_DIR"]
        with self.assertRaisesRegex(ConfigError, "ARGUS_RUNNER_STATE_DIR"):
            rs.load_settings(e)
        e["RUNTIME_DIRECTORY"] = f"{self.state}:/other"                       # what systemd sets from RuntimeDirectory=
        self.assertEqual(rs.load_settings(e).state_dir, self.state)


class Lock(Env):
    def test_second_runner_on_one_state_dir_is_refused_and_the_lock_dies_with_the_process(self):
        fd = rs.acquire_lock(self.state)
        with self.assertRaises(rs.AlreadyRunning):
            rs.acquire_lock(self.state)
        os.close(fd)
        os.close(rs.acquire_lock(self.state))                                  # released -> acquirable again
        r = subprocess.run([sys.executable, "-c", "import sys; sys.path[:0]=%r; from argus_runner import service as s; import os,time; "
                            "s.acquire_lock(__import__('pathlib').Path(%r)); print('locked', flush=True); os._exit(0)"
                            % ([str(ROOT / 'packages' / 'core'), str(ROOT / 'services' / 'runner')], str(self.state))],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout.strip(), "locked")
        os.close(rs.acquire_lock(self.state))                                  # the exited process left no stale lock


class Status(Env):
    def hb(self, **kv):
        h = rs.Heartbeat(self.state)
        h.write(kv.pop("state", "serving"), **kv)

    def test_no_file_means_not_running(self):
        self.assertEqual(rs.read_status(self.state)[0], 1)

    def test_healthy_degraded_starting_draining(self):
        self.hb()
        self.assertEqual(rs.read_status(self.state)[1]["status"], "healthy")
        for st, code in (("degraded", 3), ("starting", 2), ("draining", 2)):
            rs.Heartbeat(self.state).write(st, last_claim_error="OperationalError")
            self.assertEqual(rs.read_status(self.state)[0], code, st)

    def test_stale_heartbeat_of_a_live_process_is_unhealthy(self):
        self.hb()
        p = self.state / rs.HEARTBEAT
        d = json.loads(p.read_text())
        d["updated_at"] = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat(timespec="seconds")
        p.write_text(json.dumps(d))
        code, doc = rs.read_status(self.state)
        self.assertEqual((code, doc["status"]), (1, "stale"))

    def test_heartbeat_of_a_dead_process_is_not_running(self):
        self.hb()
        p = self.state / rs.HEARTBEAT
        d = json.loads(p.read_text())
        d["pid"] = 2 ** 22 + 12345                                              # above pid_max on Linux defaults: certainly not alive
        p.write_text(json.dumps(d))
        code, doc = rs.read_status(self.state)
        self.assertEqual((code, doc["status"]), (1, "not_running"))

    def test_garbage_is_unknown_never_healthy(self):
        (self.state / rs.HEARTBEAT).write_text("{nope")
        self.assertEqual(rs.read_status(self.state)[1]["status"], "unknown")

    def test_heartbeat_has_no_secret_and_is_replaced_atomically(self):
        self.hb(service_account="svc-engine")
        txt = (self.state / rs.HEARTBEAT).read_text()
        self.assertNotIn("password", txt.lower())
        self.assertEqual([p.name for p in self.state.iterdir() if p.name.startswith(".hb-")], [])


class Notify(Env):
    def test_sd_notify_reaches_a_real_unix_datagram_socket(self):
        path = str(self.tmp / "notify.sock")
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as srv:
            srv.bind(path)
            srv.settimeout(5)
            old = os.environ.get("NOTIFY_SOCKET")
            os.environ["NOTIFY_SOCKET"] = path
            try:
                self.assertTrue(rs.notify("READY=1\nSTATUS=serving"))
                self.assertEqual(srv.recv(256), b"READY=1\nSTATUS=serving")
            finally:
                os.environ.pop("NOTIFY_SOCKET") if old is None else os.environ.__setitem__("NOTIFY_SOCKET", old)

    def test_outside_systemd_it_is_a_quiet_no_op(self):
        old = os.environ.pop("NOTIFY_SOCKET", None)
        try:
            self.assertFalse(rs.notify("READY=1"))
        finally:
            if old is not None:
                os.environ["NOTIFY_SOCKET"] = old


class UnitFile(unittest.TestCase):
    """STATIC checks of the unit text."""
    @classmethod
    def setUpClass(cls):
        cls.text = UNIT.read_text()
        cls.d = unit_directives(cls.text)

    def one(self, k):
        self.assertEqual(len(self.d[k]), 1, k)
        return self.d[k][0]

    def test_not_root_and_no_developer_paths_or_secrets(self):
        self.assertEqual((self.one("User"), self.one("Group")), ("argus-engine", "argus-engine"))
        self.assertNotRegex(self.text, r"/home/|/root/|~/")
        self.assertNotRegex(self.text, r"(?im)^\s*Environment=.*(PASSWORD|SECRET|TOKEN|KEY)=[^%\s]", )
        self.assertNotIn("ARGUS_DATABASE_URL=", self.text)
        for cred in self.d["LoadCredential"]:
            self.assertTrue(cred.split(":", 1)[1].startswith("/etc/argus/secrets/"), cred)
        self.assertEqual(self.d["Environment"].count("ARGUS_RUNNER_PASSWORD_FILE=%d/runner_password"), 1)

    def test_lifecycle_directives(self):
        self.assertEqual(self.one("Type"), "notify")
        self.assertEqual(self.one("KillSignal"), "SIGTERM")
        self.assertEqual(self.one("Restart"), "on-failure")
        self.assertEqual(set(self.one("RestartPreventExitStatus").split()), {"2", "4", "5", "75"})
        self.assertTrue(self.one("WatchdogSec").isdigit())
        self.assertIn("argus_runner check", self.one("ExecStartPre"))                       # configuration is validated before every start
        self.assertIn("argus_runner serve", self.one("ExecStart"))
        self.assertEqual(self.one("StandardError"), "journal")
        self.assertEqual(self.one("RuntimeDirectory"), "argus-engine")

    def test_stop_timeout_exceeds_the_maximum_drain_plus_engine_grace(self):
        from argus_core.engine.runtime import SHUTDOWN_GRACE_S
        self.assertGreater(int(self.one("TimeoutStopSec")), 60 + 2 * SHUTDOWN_GRACE_S)       # 60 = the largest ARGUS_RUNNER_DRAIN_S

    def test_hardening_is_present_and_nothing_is_widened(self):
        for k, v in (("NoNewPrivileges", "yes"), ("ProtectSystem", "strict"), ("ProtectHome", "yes"), ("PrivateTmp", "yes"), ("PrivateDevices", "yes"),
                     ("RestrictSUIDSGID", "yes"), ("MemoryDenyWriteExecute", "yes"), ("LockPersonality", "yes"), ("CapabilityBoundingSet", ""),
                     ("AmbientCapabilities", ""), ("UMask", "0077"), ("ProtectKernelTunables", "yes")):
            self.assertEqual(self.one(k), v, k)
        self.assertEqual(self.one("ReadWritePaths"), "/var/lib/argus")
        self.assertNotIn("User=root", self.text)

    def test_the_unit_matches_the_runner_exit_codes(self):
        src = (ROOT / "services" / "runner" / "argus_runner" / "service.py").read_text()
        for code in self.one("RestartPreventExitStatus").split():
            self.assertRegex(src, r"\b%s\b" % code)


@unittest.skipUnless(shutil.which("systemd-analyze"), "systemd-analyze not installed (skipped, NOT passed)")
class SystemdAnalyze(unittest.TestCase):
    """REAL systemd-analyze, offline. The unit's executables do not exist on a build host, so the paths are pointed at real binaries in a copy; every
    other directive is verified as shipped. This validates syntax/known directives; it does NOT start the service."""
    def copy(self):
        t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, t, True)
        p = Path(t) / "argus-engine-runner.service"
        p.write_text(UNIT.read_text().replace("/opt/argus/venv/bin/python", sys.executable))
        return p

    def test_verify_reports_nothing(self):
        r = subprocess.run(["systemd-analyze", "verify", str(self.copy())], capture_output=True, text=True, timeout=60)
        # verify also loads units of the HOST (dependencies, default targets). Their warnings are not about this unit: on the Ubuntu 26.04
        # runner, systemd 259 warns about the host's own xfs_scrub_all.service. Only lines naming a host system unit file are set aside;
        # anything else, including every line about this unit, still fails the test.
        host_unit = re.compile(r"^/(usr/lib|lib|etc|run)/systemd/(system|user)/[^:]+:")
        ours = [ln for ln in (r.stdout + r.stderr).splitlines() if ln.strip() and not host_unit.match(ln)]
        self.assertEqual(ours, [], r.stdout + r.stderr)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_security_exposure_is_low(self):
        r = subprocess.run(["systemd-analyze", "--offline=true", "security", "--no-pager", str(self.copy())], capture_output=True, text=True, timeout=60)
        m = re.search(r"exposure level for \S+: ([0-9.]+)", r.stdout)
        self.assertTrue(m, r.stdout + r.stderr)
        self.assertLess(float(m.group(1)), 3.0)


class Installer(unittest.TestCase):
    """REAL bash against a staging --root (no systemctl, no user creation, no root needed)."""
    def run_sh(self, *args, root):
        return subprocess.run(["bash", str(INSTALL), *args, "--root", str(root)], capture_output=True, text=True, timeout=60)

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_install_is_idempotent_keeps_edits_and_creates_no_secret(self):
        r = self.run_sh("install", "--prefix", "/srv/argus", root=self.root)
        self.assertEqual(r.returncode, 0, r.stderr)
        unit = self.root / "etc/systemd/system/argus-engine-runner.service"
        env = self.root / "etc/argus/engine-runner.env"
        self.assertIn("/srv/argus/venv/bin/python", unit.read_text())
        self.assertNotIn("/opt/argus", unit.read_text())
        self.assertEqual(stat.S_IMODE(env.stat().st_mode), 0o640)
        self.assertEqual(stat.S_IMODE((self.root / "etc/argus/secrets").stat().st_mode), 0o700)
        self.assertEqual(list((self.root / "etc/argus/secrets").iterdir()), [])           # never creates a credential
        self.assertNotRegex(env.read_text(), r"(?m)^ARGUS_(RUNNER_PASSWORD|DATABASE_URL)=")
        env.write_text(env.read_text() + "ARGUS_RUNNER_MAX_REQUESTS=4\n")
        self.assertEqual(self.run_sh("install", root=self.root).returncode, 0)
        self.assertIn("ARGUS_RUNNER_MAX_REQUESTS=4", env.read_text())                       # an operator's edit survives re-install
        self.assertIn("nothing was started", r.stdout)

    def test_uninstall_removes_the_unit_only_unless_purged_and_never_secrets_or_data(self):
        self.run_sh("install", root=self.root)
        sec = self.root / "etc/argus/secrets/engine_runner_password"
        sec.write_text("x")
        data = self.root / "var/lib/argus"
        data.mkdir(parents=True)
        (data / "evidence").write_text("e")
        self.assertEqual(self.run_sh("uninstall", root=self.root).returncode, 0)
        self.assertFalse((self.root / "etc/systemd/system/argus-engine-runner.service").exists())
        self.assertTrue((self.root / "etc/argus/engine-runner.env").exists())
        self.assertEqual(self.run_sh("uninstall", "--purge", root=self.root).returncode, 0)
        self.assertFalse((self.root / "etc/argus/engine-runner.env").exists())
        self.assertTrue(sec.exists() and (data / "evidence").exists())

    def test_bad_arguments_are_refused(self):
        for args in (["install", "--prefix", "relative"], ["install", "--prefix", "/a b"], ["install", "--prefix", "/x;rm"], ["bogus"], ["install", "--wat"]):
            r = self.run_sh(*args, root=self.root)
            self.assertEqual(r.returncode, 2, (args, r.stderr))
        self.assertEqual(subprocess.run(["bash", str(INSTALL)], capture_output=True).returncode, 2)

    def test_without_root_or_staging_it_refuses_when_not_root(self):
        if os.geteuid() == 0:
            self.skipTest("running as root (skipped, NOT passed)")
        r = subprocess.run(["bash", str(INSTALL), "install"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
