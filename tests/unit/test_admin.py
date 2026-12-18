"""Unit tests for the admin package (pure functions; no root, no system changes)."""

import importlib.util
import ipaddress
import os
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "admin"))

from onionlab_admin import bridges, host, identity, settings, tor  # noqa: E402
from onionlab_admin.common import Distro, Fatal  # noqa: E402
from onionlab_admin.torctl import TorControl  # noqa: E402


def write(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


class TorrcTests(unittest.TestCase):
    def test_service_only_instance(self):
        rc = tor.render_torrc(True, True, 32, "stdout")
        lines = rc.splitlines()
        for required in ("SocksPort 0", "HiddenServicePort 80 unix:/run/onionlab-app/http.sock",
                         "HiddenServiceEnableIntroDoSDefense 1", "HiddenServicePoWDefensesEnabled 1",
                         "HiddenServiceExportCircuitID haproxy", "HiddenServiceMaxStreams 32",
                         "CookieAuthentication 1", "SafeLogging 1"):
            self.assertIn(required, lines)
        self.assertTrue(any(l.startswith("ControlPort unix:") for l in lines))
        self.assertFalse(any(l.startswith("ControlPort ") and "unix:" not in l for l in lines))
        self.assertFalse(any("127.0.0.1:" in l for l in lines if l.startswith("HiddenServicePort")))

    def test_optional_features_off(self):
        rc = tor.render_torrc(False, False, 8, "syslog")
        self.assertNotIn("PoW", rc)
        self.assertNotIn("ExportCircuitID", rc)
        self.assertIn("Log notice syslog", rc)


class ClientKeyTests(unittest.TestCase):
    KEY = "N2NU7BSRL6YODZCYPN4CREB54TYLKGIE2KYOQWLFYC23ZJVCE5DQ"

    def test_accepts_forms(self):
        self.assertEqual(tor.normalize_client_key(self.KEY), self.KEY)
        self.assertEqual(tor.normalize_client_key("descriptor:x25519:" + self.KEY.lower()), self.KEY)

    def test_rejects(self):
        for bad in ("", "abc", self.KEY[:-1], self.KEY + "A", self.KEY[:-1] + "B", self.KEY[:-1] + "1"):
            with self.assertRaises(Fatal):
                tor.normalize_client_key(bad)

    @unittest.skipUnless(tor.which("openssl"), "openssl not installed")
    def test_generated_pair_roundtrip(self):
        public, private = tor.generate_client_keypair()
        self.assertEqual(tor.normalize_client_key(public), public)
        self.assertEqual(len(private), 52)
        self.assertNotEqual(public, private)


class FirewallTests(unittest.TestCase):
    def test_render(self):
        rules = host.render_firewall({22, 2222}, [(443, "tcp"), (51820, "udp")])
        self.assertIn("policy drop;", rules)
        self.assertIn("tcp dport { 22, 443, 2222 } ct state new accept", rules)
        self.assertIn("udp dport { 51820 } accept", rules)
        self.assertIn("udp sport 67 udp dport 68 accept", rules)   # DHCP renewals
        self.assertIn("nd-neighbor-solicit", rules)                 # IPv6 must keep working
        self.assertTrue(rules.index("delete table inet onionlab") < rules.index("chain input"))

    def test_no_ssh_no_tcp_rule(self):
        self.assertNotIn("tcp dport", host.render_firewall(set(), []))

    def test_port_specs(self):
        self.assertEqual(host.parse_port_spec("443"), (443, "tcp"))
        self.assertEqual(host.parse_port_spec("53/UDP"), (53, "udp"))
        for bad in ("0", "70000", "22/sctp", "x"):
            with self.assertRaises(Fatal):
                host.parse_port_spec(bad)


class ProcNetTests(unittest.TestCase):
    def test_decode(self):
        ip, port = host._decode_addr("0100007F:1F90")
        self.assertEqual((ip, port), (ipaddress.IPv4Address("127.0.0.1"), 8080))
        ip, port = host._decode_addr("00000000000000000000000001000000:0016")
        self.assertEqual((ip, port), (ipaddress.IPv6Address("::1"), 22))
        ip, _ = host._decode_addr("0000000000000000FFFF00000100007F:0050")
        self.assertEqual(ip, ipaddress.IPv4Address("127.0.0.1"))   # v4-mapped


class SettingsTests(unittest.TestCase):
    def load(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".ini", delete=False) as fh:
            fh.write(text)
        try:
            return settings.Settings.load(fh.name)
        finally:
            os.unlink(fh.name)

    def test_defaults(self):
        s = self.load("")
        self.assertEqual(s.app_port, 8085)
        self.assertTrue(s.host("firewall"))
        self.assertEqual(s.allow_ports, [])

    def test_shipped_config_is_valid(self):
        s = settings.Settings.load(os.path.join(ROOT, "config", "onionlab.ini"))
        self.assertEqual(s.pow_mode, "auto")

    def test_invalid(self):
        for text in ("[app]\nport = 80\n", "[host]\nfirewall = maybe\n", "[tor]\npow = sometimes\n",
                     "[host]\nallow_ports = 22/sctp\n"):
            with self.assertRaises(Fatal):
                self.load(text)


class DistroTests(unittest.TestCase):
    CASES = {
        'ID=fedora\nVERSION_ID=43\n': ("rpm", False),
        'ID=debian\nVERSION_CODENAME=trixie\n': ("deb", False),
        'ID=linuxmint\nID_LIKE="ubuntu debian"\nUBUNTU_CODENAME=noble\nVERSION_CODENAME=wilma\n': ("deb", False),
        'ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.5"\n': ("rpm", True),
        'ID=opensuse-tumbleweed\n': ("suse", False),
        'ID=alpine\n': ("apk", False),
        'ID=garuda\nID_LIKE=arch\n': ("pac", False),
    }

    def test_families(self):
        for text, (family, el) in self.CASES.items():
            with tempfile.NamedTemporaryFile("w", delete=False) as fh:
                fh.write(text)
            try:
                d = Distro(fh.name)
            finally:
                os.unlink(fh.name)
            self.assertEqual((d.family, d.is_el), (family, el), text)

    def test_ubuntu_derivative_codename(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write('ID=linuxmint\nUBUNTU_CODENAME=noble\nVERSION_CODENAME=wilma\n')
        try:
            self.assertEqual(Distro(fh.name).codename, "noble")
        finally:
            os.unlink(fh.name)


class SshKeyTests(unittest.TestCase):
    KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDxW9iW3gZyD6yQm1o0b2Pp5mQ8hV0w1x2y3z4A5B6C7"

    def _home(self, tmp, lines, mode=0o600):
        import types
        os.chmod(tmp, 0o700)
        os.makedirs(os.path.join(tmp, ".ssh"), 0o700)
        path = os.path.join(tmp, ".ssh", "authorized_keys")
        with open(path, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        os.chmod(path, mode)
        return types.SimpleNamespace(pw_name="admin", pw_dir=tmp, pw_uid=os.getuid(),
                                     pw_gid=os.getgid(), pw_shell="/bin/bash")

    def test_only_real_login_keys_count(self):
        conf = {"authorizedkeysfile": [".ssh/authorized_keys"], "strictmodes": ["yes"]}
        with tempfile.TemporaryDirectory() as tmp:
            pw = self._home(tmp, ["# " + self.KEY, "cert-authority " + self.KEY,
                                  'command="/bin/true" ' + self.KEY, 'from="10.0.0.1" ' + self.KEY,
                                  "ssh-ed25519 short"])
            self.assertEqual(host.login_keys(pw, conf), [])
        with tempfile.TemporaryDirectory() as tmp:
            pw = self._home(tmp, ["restrict,pty " + self.KEY + " me@laptop"])
            self.assertEqual(host.login_keys(pw, conf), [self.KEY])
        with tempfile.TemporaryDirectory() as tmp:
            pw = self._home(tmp, [self.KEY], mode=0o666)        # StrictModes rejects it
            self.assertEqual(host.login_keys(pw, conf), [])
            conf_loose = dict(conf, strictmodes=["no"])
            self.assertEqual(host.login_keys(pw, conf_loose), [self.KEY])

    def test_accounts_sshd_would_refuse(self):
        import types
        pw = types.SimpleNamespace(pw_name="root", pw_dir="/root", pw_uid=0, pw_gid=0,
                                   pw_shell="/bin/bash")
        self.assertFalse(host.account_can_log_in(pw, {"permitrootlogin": ["no"]}))
        self.assertTrue(host.account_can_log_in(pw, {"permitrootlogin": ["prohibit-password"]}))
        nologin = types.SimpleNamespace(pw_name="x", pw_dir="/", pw_uid=5000, pw_gid=5000,
                                        pw_shell="/usr/sbin/nologin")
        self.assertFalse(host.account_can_log_in(nologin, {}))
        user = types.SimpleNamespace(pw_name="alice", pw_dir="/", pw_uid=5001, pw_gid=5001,
                                     pw_shell="/bin/bash")
        self.assertFalse(host.account_can_log_in(user, {"allowusers": ["bob carol@10.*"]}))
        self.assertTrue(host.account_can_log_in(user, {"allowusers": ["bob alice"]}))
        orig = host._ssh_connection
        try:
            # alice@10.* proves access only from a 10.x client address
            host._ssh_connection = lambda: None
            self.assertFalse(host.account_can_log_in(user, {"allowusers": ["alice@10.*"]}))
            host._ssh_connection = lambda: ("10.1.2.3", 22)
            self.assertTrue(host.account_can_log_in(user, {"allowusers": ["alice@10.*"]}))
            host._ssh_connection = lambda: ("192.0.2.9", 22)
            self.assertFalse(host.account_can_log_in(user, {"allowusers": ["alice@10.*"]}))
        finally:
            host._ssh_connection = orig
        self.assertFalse(host.account_can_log_in(user, {"denyusers": ["al*"]}))

    def test_keys_command_means_unknown(self):
        self.assertEqual(host.admins_with_keys({"authorizedkeyscommand": ["/usr/bin/fetch %u"]}), [])


class TorControlParsingTests(unittest.TestCase):
    """Drive the reply parser with a scripted fake connection."""

    def ctl(self, lines):
        c = TorControl.__new__(TorControl)
        c.sock, c.timeout, c._events = object(), 1.0, []   # all data is pre-buffered
        c._buf = bytearray(b"".join(l.encode() + b"\r\n" for l in lines))
        return c

    def test_multiline_data_and_async_events(self):
        c = self.ctl(["650 HS_DESC UPLOADED abc x y", "250+hs/service/desc/id/abc=",
                      "hs-descriptor 3", "..dot-escaped", ".", "250 OK"])
        reply = c._reply()
        self.assertEqual(c._events, [["HS_DESC UPLOADED abc x y"]])
        self.assertIn("hs-descriptor 3\n.dot-escaped", reply[0][2])

    def test_error_reply(self):
        from onionlab_admin.torctl import ControlError
        with self.assertRaises(ControlError):
            self.ctl(["552 Unrecognized key"])._reply()


class BridgeLineTests(unittest.TestCase):
    OBFS4 = ("obfs4 37.218.245.10:443 0123456789ABCDEF0123456789ABCDEF01234567 "
             "cert=AbCdEf+/0123456789abcdefABCDEF iat-mode=0")
    WEBTUNNEL = ("webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 "
                 "url=https://example.com/path ver=0.0.1")

    def test_valid(self):
        self.assertEqual(bridges.parse_line(self.OBFS4)[0:3], ("obfs4", "37.218.245.10", 443))
        self.assertEqual(bridges.parse_line("Bridge " + self.OBFS4)[0], "obfs4")
        self.assertEqual(bridges.parse_line(self.WEBTUNNEL)[1], "2001:db8::1")

    def test_rejects_injection_and_junk(self):
        bad = [self.OBFS4 + "\nClientTransportPlugin obfs4 exec /bin/sh",
               "obfs4 37.218.245.10:443 0123456789ABCDEF0123456789ABCDEF01234567",       # no cert
               "snowflake 192.0.2.3:80 0123456789ABCDEF0123456789ABCDEF01234567 url=x",
               "webtunnel 192.0.2.10:443 0123456789ABCDEF0123456789ABCDEF01234567 url=http://x/",
               "obfs4 999.1.1.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=x",
               "obfs4 37.218.245.10:70000 0123456789ABCDEF0123456789ABCDEF01234567 cert=x",
               "ClientTransportPlugin obfs4 exec /bin/sh", ""]
        for line in bad:
            self.assertIsNone(bridges.parse_line(line), line)

    def test_torrc_lines_empty_without_bridges(self):
        self.assertEqual(bridges.torrc_lines([]), [])


class IdentityTests(unittest.TestCase):
    def test_rfc8032_vector(self):
        import hashlib
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        h = bytearray(hashlib.sha512(seed).digest())
        h[0] &= 248; h[31] &= 127; h[31] |= 64          # tor's "expanded" key = clamped SHA-512
        self.assertEqual(identity.public_from_expanded_secret(bytes(h)).hex(),
                         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")

    def test_address_format(self):
        addr = identity.onion_address(bytes(32))
        self.assertTrue(addr.endswith("d.onion") and len(addr) == 62)

    def test_rejects_bad_files(self):
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "hs_ed25519_secret_key"), "nope")
            with self.assertRaises(Fatal):
                identity.read_identity(d)
            with open(os.path.join(d, "hs_ed25519_secret_key"), "wb") as fh:
                fh.write(identity.SECRET_HEADER + bytes(64))      # unclamped scalar
            with self.assertRaises(Fatal):
                identity.read_identity(d)


class WizardTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("wizard", os.path.join(ROOT, "wizard.py"))
        self.w = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.w)

    def test_set_value_preserves_comments(self):
        text = "[app]\n# keep me\nsite = demo\n\n[host]\nfirewall = yes\n"
        out = self.w.set_value(text, "app", "site", "static")
        self.assertIn("# keep me\nsite = static\n", out)
        out = self.w.set_value(out, "app", "title", "X")
        self.assertIn("site = static\ntitle = X\n\n[host]", out)
        self.assertTrue(self.w.set_value(out, "tor", "pow", "no").endswith("[tor]\npow = no\n"))

    def test_scaffolds_compile(self):
        for name, source in self.w.SCAFFOLDS.items():
            compile(source, name, "exec")




class BridgeSelectionTest(unittest.TestCase):
    FPR = "A" * 40
    CERT = "c" * 70

    def obfs4(self, ip):
        return "obfs4 %s:443 %s cert=%s iat-mode=0" % (ip, self.FPR, self.CERT)

    def web(self, host):
        return ("webtunnel [2001:db8::1]:443 %s url=https://%s/p ver=0.0.1"
                % (self.FPR, host))

    def test_destinations_are_validated(self):
        from onionlab_admin import bridges
        self.assertIsNotNone(bridges.parse_line(self.obfs4("37.218.245.14")))
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "192.0.2.1",
                   "[::1]", "[fe80::1]"):
            self.assertIsNone(bridges.parse_line(self.obfs4(ip)), ip)
        self.assertIsNotNone(bridges.parse_line(self.web("bridge.example.org")))
        for host in ("127.0.0.1", "10.1.2.3", "user@bridge.example.org", "localhost",
                     "printer.local", "x.onion"):
            self.assertIsNone(bridges.parse_line(self.web(host)), host)
        dup = self.obfs4("37.218.245.14") + " cert=" + self.CERT
        self.assertIsNone(bridges.parse_line(dup))
        self.assertIsNone(bridges.parse_line(self.obfs4("37.218.245.14") + " evil=1"))
        self.assertEqual(bridges.key(self.web("bridge.example.org")), "webtunnel bridge.example.org")

    def test_random_mix_of_types_without_probing_and_exclusions(self):
        from onionlab_admin import bridges
        obfs = [self.obfs4("37.218.245.%d" % i) for i in range(1, 6)]
        web = [self.web("w%d.example.org" % i) for i in range(1, 3)]
        orig = bridges.pt_binary
        bridges.pt_binary = lambda: ("/usr/bin/lyrebird", ("obfs4", "webtunnel"))
        try:
            chosen = bridges.select("auto", [], exclude=[bridges.key(obfs[0])], pool=obfs + web)
        finally:
            bridges.pt_binary = orig
        self.assertEqual(len(chosen), bridges.MAX_BRIDGES)
        self.assertEqual(sum(l.startswith("webtunnel") for l in chosen), 2)   # both types used
        self.assertNotIn(obfs[0], chosen)

class OfflineBundleTest(unittest.TestCase):
    def setUp(self):
        import shutil, subprocess, tempfile
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen not available")
        self.keydir = tempfile.TemporaryDirectory()
        self.key = os.path.join(self.keydir.name, "k")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key], check=True)
        with open(self.key + ".pub") as fh:
            self.pub = " ".join(fh.read().split()[:2])

    def tearDown(self):
        self.keydir.cleanup()

    def _bundle(self, tmp, tamper=False, extra=False, unsigned=False, extra_meta=False):
        import hashlib, json, subprocess
        os.makedirs(os.path.join(tmp, "pkgs"))
        os.makedirs(os.path.join(tmp, "meta"))
        files = {"pkgs/Packages": b"Package: tor\nVersion: 1\n\nPackage: lyrebird\n",
                 "pkgs/tor_1_amd64.deb": b"deb", "meta/top.txt": b"tor\n"}
        for rel, data in files.items():
            with open(os.path.join(tmp, rel), "wb") as fh:
                fh.write(data)
        manifest = {"format": 1, "id": "debian", "version": "13", "family": "deb",
                    "created": int(__import__("time").time()),
                    "arch": "amd64", "packages": ["tor"], "bridges": ["obfs4 x"],
                    "files": {r: hashlib.sha256(d).hexdigest() for r, d in files.items()}}
        with open(os.path.join(tmp, "manifest.json"), "w") as fh:
            json.dump(manifest, fh)
        if not unsigned:
            subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", self.key, "-n",
                            "package-bundle", os.path.join(tmp, "manifest.json")], check=True)
        if tamper:
            with open(os.path.join(tmp, "pkgs/tor_1_amd64.deb"), "wb") as fh:
                fh.write(b"evil")
        if extra:
            with open(os.path.join(tmp, "pkgs/sneaky.deb"), "wb") as fh:
                fh.write(b"x")
        if extra_meta:
            with open(os.path.join(tmp, "meta/tor.sources"), "wb") as fh:
                fh.write(b"x")

    def _distro(self, ident="debian", version="13"):
        from onionlab_admin.common import Distro
        d = Distro.__new__(Distro)
        d.id, d.fields = ident, {"VERSION_ID": version}
        return d

    def test_verification(self):
        import platform, tempfile
        from onionlab_admin import offline
        from onionlab_admin.common import Fatal
        if offline._ARCH.get(platform.machine()) != "amd64":
            self.skipTest("fixture is amd64")
        with tempfile.TemporaryDirectory() as tmp:
            self._bundle(tmp)
            b = offline.Bundle(tmp, self._distro(), [self.pub])
            self.assertEqual(b.names, {"tor", "lyrebird"})
            self.assertEqual(b.bridges, ["obfs4 x"])
            with self.assertRaises(Fatal):
                offline.Bundle(tmp, self._distro("fedora", "43"), [self.pub])
            with self.assertRaises(Fatal):
                offline.Bundle(tmp, self._distro("debian", "12"), [self.pub])
            other = tempfile.TemporaryDirectory()
            import subprocess
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f",
                            os.path.join(other.name, "o")], check=True)
            with open(os.path.join(other.name, "o.pub")) as fh:
                wrong = " ".join(fh.read().split()[:2])
            with self.assertRaises(Fatal):                 # signed by someone else
                offline.Bundle(tmp, self._distro(), [wrong])
            with self.assertRaises(Fatal):                 # no admin keys at all
                offline.Bundle(tmp, self._distro(), [])
            other.cleanup()
        for kind in ("tamper", "extra", "unsigned", "extra_meta"):
            with tempfile.TemporaryDirectory() as tmp:
                self._bundle(tmp, **{kind: True})
                with self.assertRaises(Fatal):
                    offline.Bundle(tmp, self._distro(), [self.pub])

    def test_packages_never_download_outside_bundle(self):
        from onionlab_admin import packages
        from onionlab_admin.common import Fatal

        class FakeBundle:
            names = {"tor"}
        d = self._distro()
        d.family = "deb"
        pk = packages.Packages(d, {}, bundle=FakeBundle())
        pk.installed = lambda name: False
        with self.assertRaises(Fatal):
            pk.install(["nftables"])

    def test_proxy_env_routes_everything_through_tor(self):
        import os
        from onionlab_admin import packages
        d = self._distro()
        d.family = "deb"
        pk = packages.Packages(d, {}, proxy=("socks5h://127.0.0.1:1", "http://127.0.0.1:2"))
        env = pk._env({})
        try:
            self.assertEqual(env["ALL_PROXY"], "socks5h://127.0.0.1:1")
            self.assertEqual(env["https_proxy"], "http://127.0.0.1:2")
            with open(env["APT_CONFIG"]) as fh:
                conf = fh.read()
            self.assertIn('Acquire::http::Proxy "socks5h://127.0.0.1:1"', conf)
            self.assertIn('Acquire::https::Proxy "socks5h://127.0.0.1:1"', conf)
        finally:
            pk.close()
        self.assertFalse(os.path.exists(env["APT_CONFIG"]))

    def test_update_tor_client_config(self):
        from onionlab_admin import torclient, bridges
        from onionlab_admin.common import Fatal
        text = torclient.torrc_text([])
        self.assertIn("SocksPort 127.0.0.1:auto", text)
        self.assertIn("ControlPort 0", text)
        self.assertNotIn("UseBridges", text)
        orig = bridges.pt_binary
        try:
            bridges.pt_binary = lambda: ("/usr/bin/lyrebird", ("obfs4", "webtunnel"))
            text = torclient.torrc_text(["obfs4 1.2.3.4:5 X cert=y"])
            self.assertIn("UseBridges 1", text)
            self.assertIn("Bridge obfs4 1.2.3.4:5 X cert=y", text)
            bridges.pt_binary = lambda: (None, ())
            with self.assertRaises(Fatal):        # never silently direct
                torclient.torrc_text(["obfs4 1.2.3.4:5 X cert=y"])
        finally:
            bridges.pt_binary = orig
        self.assertEqual(torclient._port('"127.0.0.1:41234"'), 41234)
        with self.assertRaises(Fatal):
            torclient._port("")

class HardeningTest(unittest.TestCase):
    def test_sysctl_set_is_sane(self):
        from onionlab_admin import hardening
        s = hardening.SYSCTL
        self.assertEqual(s["net.ipv4.tcp_timestamps"], "0")
        self.assertEqual(s["kernel.kptr_restrict"], "2")
        self.assertEqual(s["fs.suid_dumpable"], "0")
        self.assertIn(s["net.ipv4.conf.all.rp_filter"], ("1", "2"))
        for key in s:
            self.assertRegex(key, r"^[a-z0-9_.]+$")

    def test_units_forbid_core_dumps(self):
        import os
        units = os.path.join(os.path.dirname(__file__), "..", "..", "admin", "onionlab_admin", "units")
        for name in ("onionlab-tor.service", "onionlab-app.service"):
            with open(os.path.join(units, name)) as fh:
                self.assertIn("LimitCORE=0", fh.read())
        for name in ("onionlab-tor.openrc", "onionlab-app.openrc"):
            with open(os.path.join(units, name)) as fh:
                self.assertIn('rc_ulimit="-c 0"', fh.read())




class RedactionTest(unittest.TestCase):
    def test_admin_log_never_holds_addresses(self):
        from onionlab_admin.common import redact
        onion = "a" * 56 + ".onion"
        msg = "published %s via 37.218.245.14:443 [2001:db8::1]:443 %s loop 127.0.0.1:9" % (
            onion, "ABCDEF0123" * 4)
        out = redact(msg)
        for leaked in (onion, "37.218.245.14", "2001:db8::1", "ABCDEF0123" * 4):
            self.assertNotIn(leaked, out)
        self.assertIn("127.0.0.1", out)




class SysctlChoiceTest(unittest.TestCase):
    def test_never_weakens_a_stricter_value(self):
        from onionlab_admin import hardening
        cur = {"kernel.yama.ptrace_scope": "3", "net.ipv4.conf.all.rp_filter": "1",
               "kernel.kptr_restrict": "0", "net.ipv4.tcp_timestamps": "1"}
        got = hardening.chosen_values(cur)
        self.assertEqual(got["kernel.yama.ptrace_scope"], "3")      # kept stricter
        self.assertEqual(got["net.ipv4.conf.all.rp_filter"], "1")   # strict kept
        self.assertEqual(got["kernel.kptr_restrict"], "2")
        self.assertEqual(got["net.ipv4.tcp_timestamps"], "0")
        got = hardening.chosen_values({"net.ipv4.conf.all.rp_filter": "0"})
        self.assertEqual(got["net.ipv4.conf.all.rp_filter"], "2")




class Round2IdentityTests(unittest.TestCase):
    def test_low_order_client_keys_refused(self):
        import base64
        from onionlab_admin.common import Fatal
        for value in (0, 1, tor.LOW_ORDER_X25519 and max(tor.LOW_ORDER_X25519)):
            key = base64.b32encode(value.to_bytes(32, "little")).decode().rstrip("=")
            with self.assertRaises(Fatal):
                tor.normalize_client_key(key)

    def test_identity_import_refuses_special_files(self):
        from onionlab_admin import identity
        from onionlab_admin.common import Fatal
        with tempfile.TemporaryDirectory() as tmp:
            os.mkfifo(os.path.join(tmp, "hs_ed25519_secret_key"))
            with self.assertRaises(Fatal):
                identity.read_identity(tmp)
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "big"), "wb") as fh:
                fh.write(b"x" * 1000)
            os.symlink(os.path.join(tmp, "big"), os.path.join(tmp, "hs_ed25519_secret_key"))
            with self.assertRaises(Fatal):
                identity.read_identity(tmp)




class Round2BridgeTests(unittest.TestCase):
    LINE = "obfs4 37.218.245.14:443 %s cert=%s iat-mode=0" % ("A" * 40, "c" * 70)

    def test_duplicates_take_one_slot_and_bad_marks_expire(self):
        from onionlab_admin import bridges
        orig = bridges.pt_binary
        bridges.pt_binary = lambda: ("/usr/bin/lyrebird", ("obfs4", "webtunnel"))
        try:
            self.assertEqual(len(bridges.select("auto", [], (), [self.LINE] * 4)), 1)
        finally:
            bridges.pt_binary = orig
        state = {}
        bridges.mark_bad(state, [self.LINE])
        self.assertEqual(bridges.bad_keys(state), [bridges.key(self.LINE)])
        state["bad_bridges"][0][1] -= bridges.BAD_FOR + 1
        self.assertEqual(bridges.bad_keys(state), [])

    def test_webtunnel_servername_checked(self):
        from onionlab_admin import bridges
        base = "webtunnel [2001:db8::1]:443 %s url=https://bridge.example.org/p ver=0.0.1" % ("A" * 40)
        self.assertIsNotNone(bridges.parse_line(base + " servername=cdn.example.org"))
        for bad in ("10.0.0.1", "localhost", "x.onion", "bad_name.example"):
            self.assertIsNone(bridges.parse_line(base + " servername=" + bad), bad)




class PersistOverridesTest(unittest.TestCase):
    def test_flags_written_back_keeping_comments(self):
        from onionlab_admin.settings import Settings
        with tempfile.NamedTemporaryFile("w", suffix=".ini", delete=False) as fh:
            fh.write("[tor]\n# how to connect\nbridges = auto\n\n[host]\n# comment\nfirewall = yes\n")
        try:
            s = Settings.load(fh.name)
            s.set("tor", "bridges", "none")
            s.set("host", "time_sync", "no")
            s.persist(fh.name)
            text = open(fh.name).read()
            self.assertIn("# how to connect", text)
            self.assertIn("bridges = none", text)
            self.assertIn("time_sync = no", text)
            again = Settings.load(fh.name)
            self.assertEqual(again.parser.get("tor", "bridges"), "none")
            self.assertEqual(again.parser.get("host", "time_sync"), "no")
        finally:
            os.unlink(fh.name)




class Round3SshKeyTests(unittest.TestCase):
    KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDxW9iW3gZyD6yQm1o0b2Pp5mQ8hV0w1x2y3z4A5B6C7"
    RSA = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC" + "x" * 60

    def test_expiring_and_unaccepted_keys_do_not_count(self):
        import types
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            os.makedirs(os.path.join(tmp, ".ssh"), 0o700)
            path = os.path.join(tmp, ".ssh", "authorized_keys")
            with open(path, "w") as fh:
                fh.write('expiry-time="20990101" %s\n%s\n' % (self.KEY, self.RSA))
            os.chmod(path, 0o600)
            pw = types.SimpleNamespace(pw_name="a", pw_dir=tmp, pw_uid=os.getuid(),
                                       pw_gid=os.getgid(), pw_shell="/bin/bash")
            conf = {"authorizedkeysfile": [".ssh/authorized_keys"], "strictmodes": ["yes"]}
            self.assertEqual(host.login_keys(pw, conf), [self.RSA.rsplit(" ", 0)[0]])
            conf["pubkeyacceptedalgorithms"] = ["ssh-ed25519,ecdsa-sha2-nistp256"]
            self.assertEqual(host.login_keys(pw, conf), [])




class ControlBoundsTests(unittest.TestCase):
    def test_oversized_line_and_reply_refused(self):
        from onionlab_admin import torctl
        import socket as _s
        a, b = _s.socketpair()
        try:
            c = TorControl.__new__(TorControl)
            c.sock, c.timeout, c._buf, c._events, c._reply_deadline = a, 2.0, bytearray(), [], None
            threading.Thread(target=lambda: b.sendall(b"x" * (torctl.MAX_LINE + 10)),
                             daemon=True).start()
            with self.assertRaises(torctl.ControlError):
                c._readline()
            c._buf = bytearray()
            sender = threading.Thread(target=lambda: b.sendall(
                (b"250-" + b"y" * 60000 + b"\r\n") * 80), daemon=True)
            sender.start()
            with self.assertRaises(torctl.ControlError):
                c._reply()
        finally:
            a.close()
            b.close()




class ControlDataBlockBoundTest(unittest.TestCase):
    def test_many_data_blocks_count_toward_the_reply_limit(self):
        from onionlab_admin import torctl
        import socket as _s
        a, b = _s.socketpair()
        try:
            c = TorControl.__new__(TorControl)
            c.sock, c.timeout, c._buf, c._events = a, 2.0, bytearray(), []
            c._reply_deadline, c._reply_bytes = None, 0
            block = b"250+x=\r\n" + (b"y" * 1000 + b"\r\n") * 1000 + b".\r\n"   # ~1 MB each
            threading.Thread(target=lambda: b.sendall(block * 6 + b"250 OK\r\n"),
                             daemon=True).start()
            with self.assertRaises(torctl.ControlError):
                c._reply()
        finally:
            a.close()
            b.close()


class Delta2Tests(unittest.TestCase):
    """AUDIT-MIDAS-DELTA2-cdd329d."""

    KEY = Round3SshKeyTests.KEY

    def _home(self, tmp):
        import types
        os.chmod(tmp, 0o700)
        os.makedirs(os.path.join(tmp, ".ssh"), 0o700)
        path = os.path.join(tmp, ".ssh", "authorized_keys")
        write(path, self.KEY + "\n")
        os.chmod(path, 0o600)
        return types.SimpleNamespace(pw_name="admin", pw_dir=tmp, pw_uid=os.getuid(),
                                     pw_gid=os.getgid(), pw_shell="/bin/bash")

    def test_signer_keys_follow_per_user_match(self):
        from unittest import mock
        base = {"authorizedkeysfile": [".ssh/authorized_keys"], "strictmodes": ["yes"]}
        with tempfile.TemporaryDirectory() as tmp:
            pw = self._home(tmp)
            with mock.patch.object(host, "admin_users", return_value=[pw]), \
                    mock.patch.object(host, "sshd_binary", return_value="/usr/sbin/sshd"), \
                    mock.patch.object(host, "sshd_effective", return_value=base), \
                    mock.patch.object(host, "_user_groups", return_value=[]), \
                    mock.patch.object(host, "_locked", return_value=False):
                with mock.patch.object(host, "user_conf", return_value=base):
                    self.assertEqual(len(host.admin_public_keys()), 1)
                # A Match block denying this admin: its keys sign nothing.
                denied = dict(base, denyusers=["admin"])
                with mock.patch.object(host, "user_conf", return_value=denied):
                    self.assertEqual(host.admin_public_keys(), [])
                no_keys = dict(base, pubkeyauthentication=["no"])
                with mock.patch.object(host, "user_conf", return_value=no_keys):
                    self.assertEqual(host.admin_public_keys(), [])
                command = dict(base, authorizedkeyscommand=["/bin/fetch %u"])
                with mock.patch.object(host, "user_conf", return_value=command):
                    self.assertEqual(host.admin_public_keys(), [])

    def test_allow_negation_and_fail_closed(self):
        from unittest import mock
        base = {"authorizedkeysfile": [".ssh/authorized_keys"], "strictmodes": ["yes"]}
        with tempfile.TemporaryDirectory() as tmp:
            pw = self._home(tmp)
            with mock.patch.object(host, "_user_groups", return_value=[]), \
                    mock.patch.object(host, "_locked", return_value=False):
                self.assertFalse(host.account_can_log_in(pw, dict(base, allowusers=["!admin *"])))
                self.assertTrue(host.account_can_log_in(pw, dict(base, allowusers=["!bob *"])))
            with mock.patch.object(host, "admin_users", return_value=[pw]):
                with mock.patch.object(host, "sshd_binary", return_value=None):
                    self.assertEqual(host.admin_public_keys(), [])     # no sshd: no signers
                with mock.patch.object(host, "sshd_binary", return_value="/usr/sbin/sshd"), \
                        mock.patch.object(host, "sshd_effective", return_value=base), \
                        mock.patch.object(host, "user_conf", return_value=None):
                    self.assertEqual(host.admin_public_keys(), [])     # sshd cannot say
                    self.assertEqual(host.admins_with_keys(base), [])

    def test_upload_count_per_directory(self):
        import time as _t
        from unittest import mock
        from onionlab_admin import torctl
        c = TorControl.__new__(TorControl)
        c.sock, c._events = None, []
        addr = "a" * 56
        for line in ("HS_DESC UPLOAD %s UNKNOWN $AA~x descA HSDIR_INDEX=1" % addr,
                     "HS_DESC UPLOAD %s UNKNOWN $AA~x descB HSDIR_INDEX=2" % addr,
                     "HS_DESC UPLOAD %s UNKNOWN $BB~y descA HSDIR_INDEX=3" % addr,
                     "HS_DESC UPLOADED %s UNKNOWN $AA~x" % addr,
                     "HS_DESC UPLOADED %s UNKNOWN $BB~y" % addr):
            c._events.append([line])

        def timeout(_t):
            raise torctl.ControlTimeout("quiet")
        with mock.patch.object(c, "command"), mock.patch.object(c, "_readline", timeout):
            self.assertTrue(c.wait_for_upload(addr, _t.monotonic() + 0.3, all_dirs=True))
        # One directory still owes a reply for its second descriptor.
        self.assertEqual(c.upload_stats, (2, 1))

    def test_key_folder_must_be_inside_the_repository(self):
        from onionlab_admin import install
        with tempfile.TemporaryDirectory() as repo:
            os.makedirs(os.path.join(repo, "identity", "x.onion"))
            self.assertEqual(install._config_key_dir(repo, "identity/x.onion"),
                             os.path.join(os.path.realpath(repo), "identity", "x.onion"))
            for bad in ("/etc", ".", "./", "..", "../x", "identity/../../x", "site", "identity"):
                with self.assertRaises(Fatal):
                    install._config_key_dir(repo, bad)
            os.symlink("/tmp", os.path.join(repo, "identity", "link"))
            with self.assertRaises(Fatal):
                install._config_key_dir(repo, "identity/link/x")

    def test_every_key_copy_is_removed(self):
        from onionlab_admin import install
        with tempfile.TemporaryDirectory() as repo:
            for name in ("a.onion", "b.onion"):
                os.makedirs(os.path.join(repo, "identity", name))
                write(os.path.join(repo, "identity", name, "hs_ed25519_secret_key"), "k")
            os.makedirs(os.path.join(repo, "identity", "notes"))
            self.assertTrue(install._remove_key_copies(repo, os.path.join(repo, "identity",
                                                                          "a.onion")))
            self.assertEqual(os.listdir(os.path.join(repo, "identity")), ["notes"])

    def test_no_second_update_client_while_one_is_stuck(self):
        from onionlab_admin import torclient
        torclient._STUCK = True
        try:
            with self.assertRaises(Fatal):
                torclient.guard_ports([1, 2])
        finally:
            torclient._STUCK = False



class RealVmFedoraTests(unittest.TestCase):
    """AUDIT-MIDAS-REALVM-FEDORA41: SELinux-enforcing Fedora, stock LLMNR."""

    def render(self, selinux):
        from unittest import mock
        from onionlab_admin import install, common
        with mock.patch.object(host, "selinux_enabled", return_value=selinux), \
                mock.patch.object(host, "which", return_value="/usr/sbin/restorecon"):
            values = {"TOR": "/usr/bin/tor", "PYTHON": "/usr/bin/python3", "NFT": "/usr/sbin/nft",
                      "APP_NEED_FIREWALL": "", "TOR_SERVICE_TYPE": "notify",
                      "TOR_NOTIFY_LINES": ""}
            values.update(host.selinux_unit_values())
            return (install._render("onionlab-tor.service", values),
                    install._render("onionlab-app.service", values))

    def test_tor_enters_its_selinux_domain(self):
        tor_unit, app_unit = self.render(True)
        self.assertIn("NoNewPrivileges=no", tor_unit)
        self.assertNotIn("NoNewPrivileges=yes", tor_unit)
        self.assertIn("ExecStartPre=+/usr/sbin/restorecon -R /run/onionlab-tor /var/lib/onionlab-tor",
                      tor_unit)
        self.assertIn("ExecStartPre=+/usr/sbin/restorecon -R /run/onionlab-app", app_unit)
        self.assertIn("NoNewPrivileges=yes", app_unit)          # the app keeps it
        import re
        self.assertIsNone(re.search(r"@[A-Z_]+@", tor_unit + app_unit))   # no placeholders left

    def test_without_selinux_nothing_changes(self):
        tor_unit, app_unit = self.render(False)
        self.assertIn("NoNewPrivileges=yes", tor_unit)
        self.assertNotIn("restorecon", tor_unit + app_unit)

    def test_selinux_rule_and_labels(self):
        self.assertEqual(host.SELINUX_CIL.strip(),
                         "(allow tor_t unconfined_service_t (unix_stream_socket (connectto)))")
        labels = dict(host.SELINUX_CONTEXTS)
        self.assertEqual(labels["/run/onionlab-app(/.*)?"], "tor_var_run_t")

    def test_stock_resolver_listeners_recognised(self):
        self.assertTrue(host.stock_resolver_listener({"port": 5355, "comm": "systemd-resolve"}))
        self.assertTrue(host.stock_resolver_listener({"port": 5353, "comm": "systemd-resolve"}))
        self.assertFalse(host.stock_resolver_listener({"port": 5355, "comm": "llmnrd"}))
        self.assertFalse(host.stock_resolver_listener({"port": 53, "comm": "systemd-resolve"}))



if __name__ == "__main__":
    unittest.main()
