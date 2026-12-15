"""Unit tests for the admin package (pure functions; no root, no system changes)."""

import importlib.util
import ipaddress
import os
import sys
import tempfile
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
    def test_key_line_regex(self):
        good = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDxW9iW3gZyD6yQm1o0b2Pp5mQ8hV0w1x2y3z4A5B6C7 me"
        self.assertTrue(host.KEY_LINE_RE.search(good))
        self.assertTrue(host.KEY_LINE_RE.search('from="10.0.0.1" ' + good))
        self.assertFalse(host.KEY_LINE_RE.search("ssh-ed25519 short"))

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


if __name__ == "__main__":
    unittest.main()
