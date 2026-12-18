# AUDIT.md — design, threat model and evidence (v0.2.0)

Handoff document for reviewers. It supersedes the v0.1 notes: v0.2 is a
redesign, and the v0.1 findings are closed by the table in §4. Read §2
before changing anything: several choices exist because of a concrete
failure mode, which is named.

## 1. Scope and threat model

**What it is:** an installer plus a small demo site (hello world, simple
captcha, accounts) for a Tor v3 onion service on a single-purpose Linux
VPS. The demo pieces are meant to be replaced by the operator (§3).

**Protected:** the link between the onion address and the server's IP
address, against visitors, other onion services, network observers short
of a global passive adversary, other local accounts, and a compromised web
application (which has no network access at all, §2.5).

**What the hosting provider can and cannot see** (no blanket invisibility
is claimed):
* With an offline bundle (required unless `--allow-direct`) and bridges
  (default): the server makes no package downloads and no requests to
  torproject.org; its Tor traffic goes to bridges (obfs4/webtunnel), and
  updates go through a separate Tor client. Remaining clearnet traffic:
  NTP (chrony, only if nothing else syncs the clock), DNS/TLS for webtunnel
  bridge hosts (inherent to webtunnel), and the operator's own SSH.
* Not hidden: traffic volume and timing; the fact that the VM runs
  *something* behind bridges; and everything on the VM itself. A provider
  that inspects the VM's disk or memory can see tor, its keys and this
  software. That is out of scope; it needs a host you control.

**Not protected:** a compromised host or operator, a global passive
adversary, a provider inspecting the VM, and content the operator
publishes. Host hardening (§2.7) reduces host-compromise risk; it does not
eliminate it.

## 2. Design decisions

### 2.1 A dedicated tor instance, not the system tor
`onionlab-tor.service` runs tor as its own user `onionlab-tor` with
`--defaults-torrc /dev/null -f /etc/onionlab/torrc`, data in
`/var/lib/onionlab-tor`, and a unix control socket in `/run/onionlab-tor`.
`/etc/tor` and the distribution's tor service are never modified.

Why: v0.1 edited the system tor, which (a) clobbered or conflicted with any
existing tor setup (duplicate ControlPort/SocksPort failures; Fedora's
defaults-torrc option collisions), (b) could attach the service to a relay
or a tor used by other software, and (c) needed a fragile three-layer
fallback to let the app read tor's files. A private instance removes the
whole class.

`--defaults-torrc /dev/null` matters on Fedora: the compiled-in defaults file
there sets `User toranon` and includes `/etc/torrc.d/*.conf`. (Note: tor
accepts `/dev/null` for `--defaults-torrc` but **rejects** it for `-f`;
use `--ignore-missing-torrc -f <nonexistent>` for an empty main config.)

On Debian/Ubuntu, installing the `tor` package auto-starts a client tor
(`tor.service`/`tor@default.service`). If onionlab installed the package,
it disables that unit (recorded in state; uninstall leaves it off because
the machine never ran it before).

### 2.2 `SocksPort 0`: the service's tor carries no client traffic
Nothing on the machine can build circuits through the service's guards,
so client traffic cannot be correlated with the service's circuits.

### 2.3 No self-connections; health is read from the control socket
v0.1 fetched `/healthz` *through the onion* every 10 minutes (watchdog) and
on demand (`/selftest`). A service that regularly connects to itself creates
a recognizable circuit pattern at its own guard. v0.2 uses only:
`status/bootstrap-phase`, `status/circuit-established`,
`hs/service/desc/id/<addr>` (the service's own current descriptor), and
`HS_DESC UPLOADED` events during install and client-auth changes, plus a
loopback HTTP request to the app. None generates network traffic.

Installation succeeds only after tor reports `HS_DESC UPLOADED` for the
address, i.e. the descriptor actually reached the HSDirs.

### 2.4 Client authorization fails closed
tor **ignores** unreadable or malformed `authorized_clients/*.auth` files
with a warning and keeps serving: the service then becomes public. Verified
empirically on tor 0.4.9.16:
`[warn] Client authorization file … can't be read … Ignoring.` (v0.1 had
exactly this bug: files were root-owned 0600, unreadable by the tor user.)
Also, tor has no "Loaded N authorized clients" summary line; it logs one
`Loaded a client authorization key file X.` per file, at *info* level only.

Hence: before tor (re)loads client files, `tor.verify_clients_loadable()`
starts a throwaway tor (`DisableNetwork 1`, as `onionlab-tor`, on a temp copy
of **only** the client files — never the real keys, `Log info stdout`) and
requires a "Loaded" line for every file and no client-auth warning.
Otherwise the install/add aborts before anything is published.
Because the cookie and control socket no longer live in the HS dir, the
installer pre-creates `hs/authorized_clients/` *before* tor's first start,
so a private service is never published without authorization, not even
for one descriptor period.

Keys are validated exactly: 52 base32 chars that decode to 32 bytes with
zero padding bits (last char `A` or `Q`). `client-auth add` generates the
X25519 pair with OpenSSL and prints the private half once; it is never
stored on the server.

### 2.5 The app (`app/onionlab_app`)
Standard-library WSGI stack:

- `server.py`, a deliberately narrow HTTP/1.1 server for loopback-behind-tor:
  one request per connection; hard *total* deadlines for head (10 s) and
  body (15 s) (per-`recv` timeouts do not stop slowloris); bounded
  connections (excess closed immediately); strict parsing (origin-form only,
  no obs-fold, no duplicate Content-Length/Host, no Transfer-Encoding,
  method allow-list, size limits). These close request-smuggling and
  resource-exhaustion vectors.
- PROXY protocol v1 from tor's `HiddenServiceExportCircuitID haproxy` gives a
  per-circuit identity → per-circuit token-bucket rate limiting (LRU-bounded).
  Local clients (the watchdog) connect without a PROXY line.
- No `Server` or `Date` response headers (no banner; no clock-skew
  fingerprint). No access log.
- Strict CSP (`default-src 'none'`), `no-referrer`, frame denial, CORP/COOP.
  No JavaScript anywhere: works at Tor Browser's "Safest" level.
- Cookies: `HttpOnly; SameSite=Strict`, deliberately not `Secure` (plain
  HTTP inside the onion; `Secure` breaks non-Tor-Browser clients).
- CSRF: double-submit, HMAC-bound to a per-install secret.

The app listens on a Unix socket only tor may open (group `onionlab-web`;
tor's `HiddenServicePort 80 unix:…`), never on TCP, and requires tor's PROXY
line, so other local accounts cannot reach it or bypass client
authorization. Under systemd it has no network at all (`PrivateNetwork=yes`,
`RestrictAddressFamilies=AF_UNIX`), and on every init system the firewall
rejects any IP traffic from its uid; on OpenRC that rule is the only
enforcement, so the app's service requires the firewall service and does
not start without it. A compromised app cannot reveal the server's IP by
connecting out. It reads `app.ini`, which has no
bridge lines or host settings. The app has no access to
tor's files or control socket (v0.1's app held the control cookie, which
allows `GETINFO address`).

### 2.6 Captcha and accounts are plugins
`CaptchaProvider` (`challenge`/`verify`/`routes`) and `AuthBackend`
(`register`/`authenticate`/`create_session`/`session_user`/`end_session`)
are loaded from `onionlab.ini` by short name or `module:Class` from `site/`.

- Built-in captchas, both pure Python PNG, no JS/SVG, answers server-side
  only, single-use, expiring, store bounded, picture fixed per challenge:
  `circle` (default): click the shape with a gap; per-install look, URL path
  and field names (no shared fingerprint); a random click wins ~1 in 40-80.
  `simple`: 5 characters to type; OCR-breakable. **Honest limit:** both are
  filters that raise spam cost, nothing more; tor's PoW defense is the
  real DoS protection.
- Demo fingerprint: the demo's page layout, CSS, routes (`/login`,
  `/register`) and generic cookie names are the same on every install. The
  operator is expected to replace the demo site (§3); until then a visitor
  who knows this demo can recognise it.
- Built-in accounts: SQLite + scrypt (N=2^15, r=8, ~32 MiB), parameters
  stored per hash and bounds-checked on verify (a tampered DB cannot DoS).
  Hashing concurrency bounded. Unknown users hash a dummy (no timing
  enumeration). Session tokens 256-bit, stored as SHA-256. Idle and
  absolute expiry. Captcha is verified *before* hashing. No e-mail, no IPs.

### 2.7 Host hardening
- **Firewall:** a self-contained nftables table `inet onionlab` (input
  default-deny; established, loopback, essential ICMP/ICMPv6 incl. neighbor
  discovery; DHCPv4/v6 replies, without which a DHCP VPS loses its address at
  renewal; SSH ports). It coexists with firewalld/ufw/docker (separate
  table; a drop in any base chain drops). Loaded by `onionlab-firewall.service`
  ordered after nftables/firewalld/ufw (Debian's `nftables.service` runs
  `flush ruleset`); the watchdog restores it if flushed. SSH ports =
  `sshd -T` ports ∪ sshd listeners ∪ local ports of live sshd sessions ∪
  `$SSH_CONNECTION`. The installer **refuses** if other public TCP
  listeners exist (they would be cut off, and they share the IP) unless
  `--allow-port`/`--no-firewall`. Kernels without nf_tables (OpenVZ/LXC
  VPS) get a warning, not a failure.
- **SSH:** a drop-in `10-onionlab-hardening.conf` (sorts before
  `50-cloud-init.conf`; sshd takes the first value). SSH is key-only,
  always (owner's rule: no password-based access, ever):
  `AuthenticationMethods publickey`, passwords and keyboard-interactive off.
  To avoid lockouts, `preflight` refuses to install (before changing
  anything) unless root or a sudo/wheel/admin member has a key in its
  effective `AuthorizedKeysFile`; with an `AuthorizedKeysCommand` that cannot
  be verified, so it refuses too. If sshd still allows non-key logins after
  reload (an earlier drop-in), install fails loudly. `[host] ssh_hardening =
  no` and `--no-ssh-hardening` were removed (an old config with `no` is
  rejected). Validated with `sshd -t` (removed if invalid);
  effective value re-checked with `sshd -T`; `reload`, never restart.
- **Updates:** `onionlab-update.timer` (daily, randomized): tor upgrade, then
  distro security updates (`unattended-upgrade`, `dnf --security`, `zypper
  patch --category security`, `apk upgrade`). Arch: not automated (partial
  upgrades unsupported); `pacman -Syu` is used whenever onionlab installs
  packages there. The watchdog restarts tor whenever the running version
  differs from the installed binary, whoever upgraded it.
- **Time:** enables chrony when no time sync service runs (not in containers).
- **Relay refusal:** a public `tor` listener or an `ORPort` in any system
  torrc blocks installation unless `--allow-relay-host`.

Kernel, crash-dump and log hardening (`hardening.py`, `[host]
kernel_hardening` / `volatile_logs`, both default on, removed by uninstall):
sysctl drop-in (kptr/dmesg restrict, no unprivileged eBPF, BPF JIT
hardening, ptrace scope 1, protected links/fifos/regular, SYN cookies, **TCP
timestamps off** — uptime/clock-skew fingerprinting of hidden-service hosts —
no redirects/source routing, loose rp_filter), applied by writing /proc/sys
directly so it works without procps. Core dumps: `LimitCORE=0` /
`rc_ulimit="-c 0"` on tor and the app, systemd-coredump `Storage=none`,
`fs.suid_dumpable=0` (tor also sets itself non-dumpable). journald:
`Storage=volatile`, 64 MB, 2-day retention, no syslog forwarding. onionlab's own
admin log is in /run/onionlab-log (tmpfs: never on disk, gone at reboot) and
capped at 1 MiB. No audit logging is added (no auditd, no persistent
command history). Deliberately not added: auditd (more logs), an AppArmor profile
for tor on Debian/Ubuntu (systemd sandboxing covers the same ground; a
profile is a reasonable follow-up).

### 2.8 Packaging
- Debian/Ubuntu: deb.torproject.org, used only after checking that the
  repository serves this codename **and** architecture. The key is accepted
  only if it contains exactly one primary key with fingerprint
  `A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89`. deb822 sources with
  `Signed-By`, then `deb.torproject.org-keyring` keeps the key current.
  Ubuntu derivatives use `UBUNTU_CODENAME`.
- RHEL family: EPEL first (`epel-release`; RHEL proper via the EPEL URL;
  Oracle via `oracle-epel-release-elN`).
- Arch: `pacman -Syu --needed` (never `-Sy` alone).
- Every package onionlab adds is recorded; `--remove-packages` removes
  them only if the removal would take nothing else with it (apt simulation /
  `rpm -e --test` / `pacman -R --print`).
- Minimum tor 0.4.8 (PoW, vanguards-lite, current HS code). PoW is
  enabled when `tor --list-modules` reports it. `MemoryDenyWriteExecute` is
  kept on the tor unit (Fedora's own tor unit does the same); HashX then uses
  its interpreter instead of the JIT, which is slower but sufficient for
  verification.

### 2.9 SELinux (Fedora/RHEL/openSUSE)
The instance's paths are labeled like the distro tor's
(`tor_var_lib_t`, `tor_var_run_t`, `tor_etc_t`) with `semanage fcontext`, so
the stock `tor_t` policy applies unchanged. No custom module. `tor_t` may
`name_connect` any `port_type`, so the loopback app port needs no label.
(Verified with `sesearch` on Fedora 43.)

### 2.10 Robustness details worth keeping
- All admin logic is Python (stdlib, ≥ 3.9); `install.sh` is a POSIX-sh
  bootstrap that only ensures Python. Commands are run as argv lists, never
  through a shell. Everything runs `python3 -I -B` (isolated: no env- or
  cwd-injected modules).
- Files are written atomically (temp + fsync + rename, `O_NOFOLLOW`);
  `ensure_dir` refuses symlinks before chown/chmod as root.
- No `/tmp` fallbacks for root-written files. Logs hold no secrets (no
  address, no keys) and are removed on uninstall.
- The watchdog is inert until `install_complete` is set (v0.1 lesson: a
  timer fired mid-install and restarted a bootstrapping tor). It tolerates
  "not ready" for 20 minutes and restarts tor at most once per 30 minutes.
- Program files are replaced by stage-then-rename.

### 2.10a Identity import/export (vanity addresses)
Vanity keys are generated offline (mkp224o); onionlab imports them. The
import validates tor's 32-byte file headers, the ed25519 scalar clamping,
**derives** the public key from the expanded secret key (pure-Python RFC 8032
arithmetic, tested against the RFC vector and against tor-generated keys),
and requires the public key file, `hostname` and the v3 checksum to agree.
The live key is backed up to `/var/lib/onionlab/identity-backup-*` (root,
0700) first; success is reported only after `HS_DESC UPLOADED` for the new
address. Export writes a 0700 directory and warns that it is the secret key.

### 2.10b Bridges (stealth from the hosting network)
`[tor] bridges = auto` (default) | `manual` | `none` (`none` connects to the
Tor network directly and needs `--allow-direct`). obfs4 and webtunnel only
(lyrebird or obfs4proxy; Fedora's package is `obfs4`, obfs4 only);
snowflake/meek excluded (CDN-brokered, built for censored clients). Lines
are parsed against a strict grammar so a line can never inject torrc
options, with known parameters only, no duplicates, obfs4 addresses that
are global (no loopback/LAN/metadata), and webtunnel URL/servername hosts
that are public hostnames or global IPs (the webtunnel address itself is a
placeholder; bridges are keyed by URL host). **No probing:** candidates are
never test-connected from the server (that showed the provider a burst of
connections to bridge addresses); up to 4 are chosen at random, spread over
transport types, duplicates collapsed. Tor's own bootstrap is the test:
install watches it and, if a set stalls (no progress for 2 min or not done
in 5), marks it bad (marks expire after 14 days) and tries another, up to 4
rounds. With a bundle, candidates are the bundle's spares and the server
never contacts bridges.torproject.org; without one (`--allow-direct`) it
makes one Moat request (generic User-Agent; one more to the defaults
endpoint only if the first returns none). The watchdog has no network: it
can only switch to unused bundle spares (`ReadWritePaths=/etc/onionlab` to
rewrite torrc); with none left it reports "recovery required". The update
client uses bundle spares the service is not using when available.

### 2.10c Offline bundles and updates through Tor
* **Building** (`bundle.py`, via `wizard.py bundle`), on the operator's
  computer, in a disposable container of the exact target
  distribution/version/arch (image pulled through the proxy; digest recorded;
  `--image-digest` pins it). Debian/Ubuntu: `apt-cache depends --recurse`
  closure fetched with `apt-get download` (apt checks every hash against the
  signed Release); RPM: `dnf download --resolve --alldeps`. Every required
  package must exist, and a **test install from the bundle alone** must
  succeed in the container, or the build fails. Downloads go through local
  Tor when a Tor SOCKS port answers (checked to really be Tor) or `--proxy`;
  otherwise the builder says the download is direct. The container uses the
  host network so it can reach the local Tor port (operator-side, trusted).
  **Decoys** (10–24 random everyday packages, shuffled into the same batch,
  then discarded) only make the operator's download set differ from the
  server's; they are not an anonymity guarantee.
* **Authenticity:** `manifest.json` and `SHA256SUMS` are signed with the
  operator's SSH key (`ssh-keygen -Y sign`, namespace `package-bundle`). The
  server accepts only a signature by a key that gives an administrator a
  normal login (same rules as §2.7: no CA, forced-command or from= keys),
  before any file is used, in Python and in `install.sh` (Python bootstrap)
  alike. Every file must be listed (unlisted files and symlinks anywhere
  are refused), the architecture/distribution/version must match, the
  bundle may not be older than 180 days nor older than the last one
  installed (rollback) unless `--allow-old-bundle`. RPM installs keep
  `gpgcheck=1` against the distribution keys in the signed bundle; apt uses
  a private file source (trusted only after the checks above) with
  `APT_CONFIG` pointing `Dir::Etc::Parts` at an empty directory, so the
  system's apt.conf.d hooks and proxies play no part; dnf runs
  `--noplugins`. Repository configuration is generated in code; the Tor
  Project key fingerprint is re-checked when gpg is present. Owner decision
  (§6): a separate package-signing key instead of the admins' SSH keys.
* **Updates through Tor** (`torclient.py`): a second tor, never the
  service's, under its own account (`onionlab-upd`) and directory
  (`/var/lib/onionlab-update`), as a transient systemd unit; its torrc
  (bridge lines included) is a 0600 file. Its ports are chosen and guarded by
  an nftables rule (only root and `_apt` may connect) BEFORE it starts, it
  must report exactly those ports over its control socket (SAFECOOKIE, pinned
  cookie file), and it is stopped before the rule is lifted. The update
  service itself is confined to localhost (`IPAddressDeny=any`), so a package
  tool that ignored the proxy fails instead of fetching directly. apt via a
  temporary `APT_CONFIG` (covers unattended-upgrade), dnf via
  `--setopt=proxy`; other package managers only under systemd. No direct
  fallback. Distro update timers (apt-daily, dnf-makecache, dnf-automatic)
  are disabled before tor first starts and re-enabled at uninstall, after
  the Tor repository source is removed.

### 2.11 Post-quantum ("harvest now, decrypt later") inventory

| layer | algorithm | PQ status | onionlab action |
|---|---|---|---|
| tor ↔ guard relay (link TLS) | X25519+ML-KEM-768 hybrid, tor ≥ 0.4.8.17 with OpenSSL ≥ 3.5, if the guard supports it | **partly PQ** | `onionlab status` reports whether this build can (Fedora 42+/Debian 13 yes; Debian 12/Ubuntu 24.04 no: OpenSSL 3.0) |
| circuits (ntor), onion-service intro/rendezvous, descriptor and client-auth encryption | X25519 / Ed25519 | classical | none possible: Tor protocol. Arrives with tor upgrades, which the update timer applies |
| SSH (administration) | `mlkem768x25519-sha256`, `sntrup761x25519-sha512` hybrids | PQ when both ends support it | drop-in puts supported hybrids first (`KexAlgorithms ^…`), classical kept for old clients; dropped automatically if sshd rejects the line |
| installer HTTPS (Tor repo) | Python/OpenSSL defaults | PQ hybrid with OpenSSL ≥ 3.5 and a supporting server | none needed |
| app secrets: scrypt, HMAC-SHA256 CSRF, 256-bit session tokens stored as SHA-256 | symmetric/hash | quantum-resistant at these sizes (Grover: at most quadratic speedup) | — |

Not done on purpose: *requiring* PQ SSH key exchange (would lock out older
SSH clients). An operator who controls all clients can set `KexAlgorithms`
to the PQ list only.

## 3. Customization contract
`wizard.py` (local, stdlib-only) writes `config/onionlab.ini` preserving
comments, scaffolds `site/my_captcha.py`, `site/my_auth.py`,
`site/my_site.py`, validates (`check`), and previews locally. The installer
validates the config as the app user (`onionlab-app --check`) before
touching the running service. See `site/README.md`.

## 4. v0.1 findings → resolution

| v0.1 finding | resolution |
|---|---|
| `/diag` exposed hostname/kernel/RAM/disk/uptime/load | removed with `/selftest` and the dashboard; only the site is served |
| `--ssh` exposed sshd (same host key as clearnet → IP correlation) | removed. A safe version would need a separate sshd with its own host keys; not provided |
| client auth fail-open (root-owned files unreadable by tor) | §2.4: correct ownership by construction, pre-start placement, positive load verification |
| self-connect health checks | §2.3 |
| app held the control cookie; app could reach clearnet | §2.5: app has neither |
| no host hardening; relay co-hosting | §2.7 |
| Tor key fingerprint not verified | §2.8 |
| OpenRC: app ran as root, env file ignored | OpenRC scripts with `command_user`, `supervise-daemon`, explicit args |
| `sudo -u` dependency (absent on minimal VPS) | not needed: Python `subprocess(user=…)` |
| RHEL family without EPEL; Amazon Linux | EPEL handled; Amazon Linux unsupported (no tor package) |
| Debian `tor.service` wrapper | irrelevant: own unit |
| `pacman -Sy` partial upgrades | `-Syu` |
| `readonly LOG_FILE` + `/tmp` fallback | no `/tmp`; Python logging to `/run/onionlab-log` |
| uninstall left the log (address, token), ACLs | everything removed; no ACLs used |
| unbounded threads / slowloris / per-request subprocess | §2.5 |
| `Server` banner | removed, plus `Date` |
| doctor/update depended on the repo checkout | installed `onionlab` CLI |

## 5. Test evidence (2026-12-15)

**Unit tests:** `python3 -m unittest discover -s tests/unit` (count in the
latest commit message); among them
(HTTP parser and limits incl. slowloris, connection cap and per-circuit rate
limits on a live socket; PROXY v1; static-file escape attempts; template
escaping; CSRF; captcha single-use/expiry/bounds/PNG validity; scrypt auth,
sessions, hashed tokens, hostile hash parameters; full register/login/logout
flow; torrc content; client-key validation and OpenSSL key generation;
firewall rendering; /proc/net decoding; settings; distro detection; control
protocol parsing; bridge-line grammar incl. injection; ed25519 derivation vs
RFC 8032; wizard ini editing and scaffolds).

**Integration** (`tests/integration/run.sh <target>`): a fresh systemd (or
OpenRC) container per target, real install from the repo, real Tor network.
Each run checks: quiet install prints the URL; `onionlab status` clean;
hs dir ownership/mode; app not public; nft table loaded; SSH password login
disabled (root has a key); no `Server` header; distro default tor off;
watchdog unit runs under its sandbox; **hello world fetched through a separate
tor client**; client auth: **unauthorized client refused, authorized client
served**; watchdog heals a killed app, a stopped tor and a flushed firewall;
re-run idempotent with the same address; identity export, import of a fresh
tor-format key (published and reachable), restore of the original, corrupt key
rejected; uninstall leaves no users/units/firewall/drop-in/logs; reinstall
keeps the address; purge with `--remove-packages` removes tor.

| target | result |
|---|---|
| Debian 13, signed offline bundle, all package sources removed, bridges (9b1e4909, 2026-12-16) | all 25 checks pass |
| Fedora 43, signed offline bundle, all package sources removed, bridges (9b1e4909, 2026-12-16) | all 25 checks pass |
| Ubuntu 24.04, Alpine 3.22 (OpenRC) | passed at v0.2.0; not re-run for round 3 |
| Rocky 9 | no result: its systemd 252 cannot boot in a rootless container on the test host (credentials "Protocol error", inotify limits); needs a VM (OQ-3) |
| Arch | not re-run (OQ-3) |

Each run checks, among others: install from the signed bundle with no
package source available; key-only SSH confirmed against the running sshd;
no app TCP listener, local users refused at the app socket, no PROXY line
refused; outbound rule for the app uid; kernel/crash/log hardening files;
updates through the separate Tor client with distro timers off; onion
reachable through a separate Tor client; client authorization (unauthorized
refused, authorized served); watchdog heals; identity import/export;
uninstall restores timers and leaves nothing behind; installing with `[tor] identity` publishes that address. Unit tests: 92.

Bugs found by these runs and fixed (each would have hit real users):
container sandbox namespace failures (now probed, §2.10); `socket.makefile`
unusable after a timeout (control client rewritten on raw socket + select);
`/run/sshd` missing and PID-1-owned listener on socket-activated sshd
(Ubuntu 24.04) — SSH ports were undetected and sshd validation failed; port
probe tripped by TIME_WAIT; re-owned data after uninstall; package provenance
lost across uninstall/reinstall; tor rejects `-f /dev/null`.

**Containers vs. a real VPS:** in rootless containers systemd cannot apply
ProtectHostname/ProtectKernelTunables/ProtectControlGroups to a non-root
service, and cgroup-BPF IP filtering is not enforced; onionlab detects both
and reports them in `status` (a VM gets the full sandbox).

## 6. Open questions and owner decisions

- **OQ-1 (highest value): Fedora/Rocky on a real VM with SELinux
  enforcing.** Containers cannot test it. Open points: the tor unit's
  ExecStartPre/ExecReload client check runs Python in the unit's domain, not
  `tor_t`; the update client's transient unit may transition to `tor_t`
  (labels are set for `/var/lib/onionlab-update`); `tor_t` connecting to the
  app's Unix socket in `/run/onionlab-app`. Needs a disposable Fedora VM (the
  development machine runs the owner's relay, so it is not used).
- **OQ-2:** the built-in captchas are filters, not walls (§2.6); pair with
  tor's PoW defense (on by default) or replace them.
- **OQ-3:** Rocky 9 and Arch have no current passing integration run;
  openSUSE is untested.
- **OQ-4 (owner):** a dedicated package-signing key instead of admin SSH
  keys for bundles.
- **OQ-5:** Tor's circuit/onion-service handshakes are not post-quantum
  (upstream).
- **OQ-6:** the app server is one-request-per-connection by design; larger
  sites should put their app behind a production server that speaks PROXY
  v1 on a Unix socket.
- **OQ-7:** Arch is not auto-updated (partial upgrades unsupported).
- **OQ-8:** full vanguards is not available in C-tor.
- **OQ-9 (owner): EndGame.** Its V3.5 setup builds nginx/LuaJIT on the
  server, uses Debian 12 only, opens a TCP/world-writable control port and
  ships no license; integrating it as-is would break several rules above.
  Proposed: a native "front" layer with its ideas (queue, signed access
  cookie, circuit-kill helper) or EndGame on a separate front server.

## 7. Round-2 audit resolution (AUDIT-*-7030d20 / af9c4bf)

| finding | resolution |
|---|---|
| ChatGPT-1 root controller trusts peer cookie path | pinned cookie per instance, O_NOFOLLOW regular 32-byte file owned by the instance user, SAFECOOKIE (`torctl.py`) |
| ChatGPT-2 access mode fails open | mode stored with the identity; missing/invalid = refuse to start; existing identity w/o mode needs `--public`; client changes reload through ExecReload |
| ChatGPT-3, Muse-4 SSH proof | keys parsed (no comments/CA/command=/from=/revoked, StrictModes), accounts sshd would refuse excluded, primary-group and sudoers admins, `PermitRootLogin no` kept, `sshd -T -C` per admin and client address, running daemon asked for its methods |
| ChatGPT-4, Muse-2, Grok-1 direct-traffic gates | `bridges=none` needs `--allow-direct`; install.sh refuses to download Python without a bundle unless `--allow-direct`; running system tor refused unless `--stop-system-tor` (restored at uninstall); mask failure fatal; updaters disabled before tor starts and verified |
| ChatGPT-5, Muse-5 verifier parity, replay | install.sh: same signer rules, full inventory, symlinks, arch, age; `created` timestamp, 180-day and rollback checks |
| ChatGPT-6, Muse-1, Grok-2 watchdog refresh | bundle spares only, torrc writable for the watchdog, OSError handled, "recovery required" otherwise |
| ChatGPT-7 lock suppresses firewall recovery | firewall checked/restored on every watchdog run; only other repairs take the lock; integrity = digest of the loaded table; restore uses current SSH ports |
| ChatGPT-8, Muse-12 uninstall | jobs stopped first, `--yes` required non-interactively, repo removed before timers return, old records migrated, recorded users only, chrony/crond restored, sysctl prior values written back, lock inode kept, end state verified |
| ChatGPT-9, Muse-6 update proxy lifetime | ports guarded before start, verified, tor stopped before unguard; separate bridges; unsupported managers refused off systemd |
| ChatGPT-10, Muse-8/11, Grok-3 logs/config | journald restart checked; old journals reported (`--purge-old-logs`); admin log in /run, redacted; app gets `app.ini` without bridges, main config root-only; unknown settings refused |
| ChatGPT-11, Muse-13 HTTP | head limit vs delimiter, `_` header names refused, empty Host refused, rate limit and per-circuit concurrency before parsing, 8 MB response cap, ASCII Content-Length, static index/special-file containment, login throttle, account cap, rehash, captcha PNG decoder bounded |
| Muse-7 firewall | forward chain drops; only root/tor/update/_apt/time/network accounts may send off-host; UDP listeners checked in preflight; owners by executable and uid |
| Muse-9 identity | import reads regular small files only; single backup kept; low-order client keys refused; import and client add roll back |
| Muse-10, Grok-5 | failed install reported by the watchdog; exact tor version compare; `TimeoutStartSec=300` |
| Muse-14 | `--image-digest`; closure test install; required packages enforced; Debian semanage; bridge dedupe/expiry/servername; Tor repo half-setup removed; firewall before chrony; SELinux via `/sys/fs/selinux`; Mageia-style fedora-likes refused before any change; wizard atomic save, full check, preview cleanup; CLI overrides persisted to the config |
| Grok-6 chrony | kept (tor needs a correct clock); documented as remaining clearnet traffic in §1 |

## 8. Round-3 audit resolution (AUDIT-MIDAS-ROUND3-bdd1653)

| finding | resolution |
|---|---|
| 1 watchdog firewall race | every repair under the global lock, state re-read inside it; busy = report only |
| 2 install.sh signer parity | shell accepts a strict subset (root's plain keys, only if sshd allows root key login, StrictModes, not locked); same version rule as Python; future-dated bundles refused |
| 3 SSH proof residuals | `user@host` AllowUsers counts only for the current client address; `expiry-time` keys and key types outside `PubkeyAcceptedAlgorithms` excluded; per-user `sshd -T -C` (Match) for key files; `forced-commands-only` kept; SIGHUP for a hand-started sshd; unanswerable daemon probe is fatal when an ssh client exists |
| 4 bundle freshness | future `created` refused (Python and shell); the newest-bundle record is written only after a successful install |
| 5 closure proof | a fresh container of the target, no network, only the bundle mounted, RPM with gpgcheck=1 |
| 6 vanity | image pulled through Tor and pinned by digest; socks5h only; no-Tor requires `--direct`; the key is generated in a container with no network |
| 7 builder | 0700 work dir; output symlinks refused; digest required; one Moat request (+ defaults) with a generic User-Agent |
| 8 control client | line, reply, data and event-queue limits; one deadline per reply |
| 9 other tor | any running tor not owned by onionlab's accounts is detected by executable; units can be stopped with `--stop-system-tor`, others must be stopped by the operator |
| 10 runtime direct gates | `--allow-direct` recorded at install; updates refuse `bridges=none` / `updates_via_tor=no` without it |
| 11 update guard | the guard is lifted only after tor is confirmed stopped |
| 12 firewall | DHCP ports count as expected only for known DHCP clients |
| 13 uninstall verification | also checks the update guard table, created accounts and onionlab tor processes |
| 14 hardening | effective journald Storage verified via `systemd-analyze cat-config`; `unprivileged_bpf_disabled=2` kept; prior values restored when switched off; no prior recorded after state loss; purge removes loose files |
| 15 accounts/files | reused accounts must be system accounts without login; the socket group may hold only tor and the app; repository symlinks refused; temp files `mkstemp` (O_EXCL); staging symlink unlinked |
| 16 identity | new backup completed before older ones are removed, unique names; failed key write restores the old key; client removal rolls back |
| 17 web | `write()` counted in the 8 MB cap; CR/LF/NUL in response headers refused; security headers on error responses; login throttle tracks valid usernames only; OpenRC app requires the firewall service |
| 18 low | wizard defaults to bridges `auto`; unknown config sections refused; settings rewrite via mkstemp; system dirs first in PATH (also install.sh); environment allow-list; timed-out commands killed with their process group; static cap 8 MB; app numeric settings bounded; docs corrected |
| owner decisions | dedicated bundle signer (OQ-4); demo fingerprint (replace the demo, §2.6); SELinux enforcing, Rocky and no-Python Debian need VMs (OQ-1/3) |

## 9. Delta audit resolution (AUDIT-MIDAS-DELTA-a3a2dc3)

| finding | resolution |
|---|---|
| HIGH install.sh signer subset | the shell check now judges root's keys by sshd's own settings for root (`sshd -T -C user=root`, Match included): PermitRootLogin, AuthorizedKeysCommand, root's shell and lock, DenyUsers/AllowUsers/DenyGroups/AllowGroups (user@host patterns never count), every AuthorizedKeysFile path with StrictModes, RevokedKeys (`ssh-keygen -Q`), PubkeyAcceptedAlgorithms; plain key lines only. Python's checks are a superset of these. |
| control client byte caps | every byte of a reply, data blocks included, counts toward 4 MB; events capped at 1000 x 64 KB |
| rsync copies .git/.env and the key persists | documented command excludes `.git`, `.env`, `*.bak`; after a successful install the installer deletes the server-side copy of a configured key folder; later installs keep the installed address; GUIDE says to delete the folder after uninstall |
| regressions | HOME is the target account's for `as_user` commands; the OpenRC app needs the firewall service only when the firewall is applied; vanity fails loudly if libsodium is missing |
| future-dated freshness | the recorded time is never later than now |
| remaining PARTIAL notes (accepted) | closure proof uses the distribution's base container image (smaller than cloud images, so a superset is installed on a real server); deb file source is `trusted=yes` after signature + checksum verification; vanity's image digest is trust-on-first-use through Tor; container `--network host` on the operator's machine (to reach local Tor) |


## 10. Captcha variety and key sign-in (owner request, 2026-12-17)

| change | security-relevant properties |
|---|---|
| captcha look | 9 shapes, open/closed task, colours/palettes, background colours or own PNG, size, stroke, shape size, count, gap, clutter, prompt: each drawn from the install secret unless set; fixing one option never changes the others' draws |
| captcha markup | wrapper element, prompt element, element order, image URL suffix, id length, route/field/class name lengths, failure text and PNG filter/compression level drawn per install; the answer still lives only in server memory, single use |
| key sign-in (`[auth] login`) | pure-stdlib verification (`auth/keys.py`): Ed25519 per RFC 8032 (test vector + GnuPG + OpenSSH signatures in the unit tests), RSA PKCS#1 v1.5 with SHA-2 only (2048-8192 bits); OpenPGP v4 keys (EdDSA legacy and RFC 9580 Ed25519, RSA), SSHSIG with a per-install namespace; challenges random, bound to the username, single use, 10 min, bounded store; a challenge is issued for any username (no enumeration); key-only accounts cost a password hash on password attempts (no timing difference); failed signatures count toward the per-username throttle; private keys pasted by mistake are refused |
| `both` (two factors) | the password is checked first; the challenge carries the password-verified user and the signature must come from that same account |
| usernames | `suggested`/`assigned`: two words + digits from `secrets`; an assigned name is HMAC-bound to the form (1 h) so it cannot be edited |
| not done | OpenPGP v6 keys/signatures and key expiry/revocation are not consulted (the registered key is the credential) |

## 11. Delta2 audit resolution (AUDIT-MIDAS-DELTA2-cdd329d)

| finding | resolution |
|---|---|
| Python signer ignored per-user Match | `admin_public_keys()` judges each admin by `user_conf()` (Match included), skips AuthorizedKeysCommand accounts, and `login_keys()` returns nothing under `PubkeyAuthentication no`; unit-tested |
| shell signer context | Match evaluated for the real client address (`SSH_CONNECTION`), root's home from the passwd database, `PubkeyAuthentication no` refused; Deny lists match the user part of user@host and ignore negations, Allow lists ignore user@host and fail on a matching `!pattern` (both stricter than sshd) |
| HSDir wait | field order checked against a live tor 0.4.9.16 (`HS_DESC <action> <address> <auth> <hsdir> ...`: the code already read the HSDir). Real defect found: one HSDir can receive both descriptors and UPLOADED names only the HSDir, so pending uploads are now counted per HSDir, not a set; all-failed returns after 30 s quiet instead of the 10-min deadline; the summary says "accepted by N of M" |
| update failover exposure | an update client that cannot be stopped sets a flag: no further client starts (its guard is never rewritten) and failover aborts; failover also covers a download failing after bootstrap; spares are marked bad only when tor ran but could not get through |
| key-copy deletion | `[tor] identity` must be a relative folder inside the repository, no symlinks on the way; every key folder in the copy's `identity/` is deleted and a failed deletion is reported; a missing folder is an error unless it is the one an earlier install removed (recorded, kept across non-purge uninstall) |
| low | rsync instructions add `--delete` and exclude `.env.*`; a future-dated bundle is refused and the recorded time is never later than now (§9) |

## 12. Key sign-in audit and delta3 resolution (AUDIT-MIDAS-KEYSIGNIN-7718017, AUDIT-MIDAS-DELTA3-e905e01)

| finding | resolution |
|---|---|
| MEDIUM-HIGH private key appended to a public block was stored | "PRIVATE" anywhere in the paste is refused before parsing; OpenPGP keys are stored as freshly armored key packets only (primary + signing subkeys), nothing else from the paste; unit-tested with GnuPG exports |
| small-order Ed25519 keys/R | small-order points refused in keys and in every signature's R; unit-tested with the identity point |
| cross-site relay | every challenge names the onion address the visitor typed and a per-install site ID; SSH signatures also carry the per-install namespace |
| unauthenticated CPU/memory | at most 16 signing subkeys; the signature's issuer selects the one key tried; at most 2 verifications at once; pending registrations capped at 2000 and hold a scrypt hash, never the plain password |
| enumeration timing | unknown usernames are verified against a key nobody holds |
| accepted (low) | key expiry/revocation not consulted and one key may serve several accounts (the registered key is the credential; to retire it, change it); an assigned username offer is reusable for 1 h and can be re-drawn (it only names a free account) |
| AllowUsers negation (Python) | a matching `!pattern` fails an allow list |
| sshd evaluation failure / sshd absent | fail closed: no admin counts and no key signs a bundle |
| stuck update client across runs | recorded on disk; each run stops and confirms the old client is gone before rewriting the guard, else refuses |
| key folder containment | `[tor] identity` must be inside `identity/`; the removal is recorded only after the folder is verifiably gone |
| accepted | Match Host is evaluated as localhost (sshd's reverse lookup of the admin is unknowable offline); `--identity` paths outside the repository are not deleted by design |

## 13. Real-VM Fedora 41 (SELinux enforcing) and delta4 (AUDIT-MIDAS-REALVM-FEDORA41, AUDIT-MIDAS-DELTA4-01b5309)

Decided SELinux model: tor runs **confined in the distribution's own `tor_t` domain** (stricter than any systemd option), with the standard policy plus one rule. Verified against the policy itself (`sesearch` on Fedora's targeted policy; the module built with `semodule -n -i` in a Fedora 41 container):

| finding | resolution |
|---|---|
| HIGH tor never starts (NNP blocks init_t -> tor_t) | the policy has no `nnp_transition` init_t -> tor_t, so on SELinux systems the tor unit (and the update tor client) run with `NoNewPrivileges=no`; every other sandbox option stays. Without SELinux nothing changes. |
| labels not applied | `restorecon -R` after the installer creates its directories, and `ExecStartPre=+restorecon` in the tor and app units on every start (systemd recreates RuntimeDirectory with `var_run_t`; this also covers reboots) |
| tor_t cannot reach the app (found here, not in the VM report) | standard tor_t may connect to no Unix socket except systemd-socket-proxyd's; the app's socket directory is labelled `tor_var_run_t` and one CIL rule is loaded: `(allow tor_t unconfined_service_t (unix_stream_socket (connectto)))` (removed by uninstall) |
| failures not explained | a failed tor start shows tor's last log lines and recent SELinux denials naming tor |
| MEDIUM stock LLMNR listener blocks install | systemd-resolved's LLMNR (5355) and mDNS (5353) listeners are recognised by preflight and switched off by hardening (resolved.conf.d drop-in, verified closed, removed by uninstall) |
| checked, fine | tor_t may connect to any port, execute bridge transports in /usr/bin, and bind loopback ports in the ephemeral range (not name_bind-checked), so the update client works confined |
| delta4 low | `admins_with_keys` returns nobody when sshd's settings are unreadable; the stuck-client check fails closed without pgrep outside systemd |
| accepted (low) | the unknown-user dummy verification equalizes Ed25519 cost only |
| still to run on the real VM | install with these fixes; client-auth add/remove; bundle + bridges; reboot; uninstall |
