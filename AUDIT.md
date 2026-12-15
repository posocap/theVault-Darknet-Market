# AUDIT.md — handoff notes for external auditors

This document is written for an AI (or human) auditor reviewing onionlab's
design and implementation. It records the reasoning behind every significant
decision, what was tested and how, and what remains open or assumed. Read it
top-to-bottom before changing anything; several choices look odd until the
constraints behind them are understood.

---

## 1. What this project is

A one-command installer that turns a fresh Linux machine into a Tor v3
hidden-service test lab: tor plus a small stdlib-only diagnostics web app
reachable only over the onion network, with layered self-diagnostics and
self-healing. It is a test/experiment harness, not production infrastructure.

**Threat model assumed:** a single-tenant machine, root-trusted operator, no
physical adversary. The anonymity goal is that the onion service cannot be
linked to the machine's public IP by network observers and is discoverable
only by people who hold the address (optionally, only authorized clients).
It is NOT a defense against a compromised host, a malicious operator, or a
global passive adversary.

## 2. Architecture decisions and their reasoning

### D1 — stdlib-only Python app
No pip, no venv, no supply-chain surface. `ThreadingHTTPServer` is adequate
for a diagnostics service. Cost: the minimal SOCKS5 client in `hs-app.py` is
hand-rolled (~40 lines). It was tested live (see §5) but is less battle-
tested than a library would be. If you change it, re-run `/selftest`.

### D2 — tor config as a drop-in fragment, not direct torrc edits
`/etc/tor/torrc.d/onionlab.conf` when the distro torrc already includes that
directory (Fedora does); otherwise `/etc/tor/onionlab.torrc` plus one
`%include` line appended to torrc. Rationale: zero clobbering of distro or
user config, trivially reversible by uninstall. Debian/Ubuntu take the
%include path; Fedora takes the drop-in path. Both were exercised.

### D3 — cookie placement: `/var/lib/tor/control.authcookie`
Initial design put the cookie inside the HS dir. Live testing showed tor
writes the control cookie *before* creating the HiddenServiceDir, so that
path fails on a fresh install ("No such file or directory" in tor's log,
then tor exits). The cookie now lives in the data dir root. Corollary: the
installer must ensure `/var/lib/tor` exists *before* tor's first start —
Debian's package pre-creates it, Fedora's does not (this killed tor on the
first Fedora run). `prepare_data_dir()` handles it.

### D4 — the "readability problem" and its three-layer solution
The app (user `onionlab`) must read tor's `hostname` and cookie files, but
tor creates its data with restrictive perms under the daemon's own user,
whose name and group vary: `debian-tor` (Debian), `tor` (Arch/Alpine),
`toranon` (Fedora — discovered live; the unit file shows no `User=`, the
`User toranon` directive hides in `/usr/share/tor/defaults-torrc`), or
sometimes root with no group at all. The layered solution:

1. **Group membership** (preferred): after tor starts, detect the group tor
   actually stamps on its files (`detect_tor_group()` checks `/var/lib/tor`
   then the cookie file, rejecting `root`), and give the app unit
   `SupplementaryGroups=<group>`. Also `DataDirectoryGroupReadable 1`,
   `HiddenServiceDirGroupReadable 1`, `CookieAuthFileGroupReadable 1` in the
   tor fragment.
2. **ACL fallback** (`ensure_hs_readable()`): if the app user still cannot
   read the hostname, `setfacl` grants traversal on `/var/lib/tor` (easy to
   miss: traversal needs `x` on *both* the data dir and the HS dir — this
   was a live bug) and read on the files.
3. **Copy fallback**: a world-readable copy of the hostname at
   `/etc/onionlab/onion.address`, read by the app as a secondary candidate.
   The address is derived from a persistent key, so a stale copy is still
   the correct address unless the key was regenerated.

`HiddenServiceDirGroupReadable 1` exists precisely for this; without it the
HS dir is mode 0700 and *no* group trick works.

### D5 — watchdog with an install marker
`onionlab-watchdog.timer` fires every 10 min and runs `scripts/watchdog.sh`:
re-assert readability (tor rewrites its files on every restart), check the
full path (tor active, app active, `/healthz` over the onion), restart once
if broken, re-check, exit non-zero if still dead.

Two live bugs this design had, both fixed and worth remembering:
- **It fired during install.** `OnBootSec=5min` is already in the past on any
  running system, so enabling the timer fires it *immediately* — mid-install,
  when the app legitimately isn't running yet. The watchdog then restarted
  tor during its first bootstrap. Fixed with an install-completion marker:
  the watchdog is inert until `/etc/onionlab/installed` exists (written only
  after the installer's self-test passes).
- **It would restart tor mid-bootstrap.** A tor that is active but still
  bootstrapping is *normal* after any restart; restarting it again just
  resets the (slow) bootstrap. The watchdog now treats "tor active +
  bootstrap <100%" as healthy-enough and waits for the next cycle.

### D6 — endpoints and what is gated
- `/healthz` is always open: a liveness probe that needs auth is useless,
  and it leaks nothing (`ok\n`).
- `/diag` and `/selftest` optionally require a bearer token
  (`install.sh --token`, stored root-only in `/etc/onionlab/onionlab.env`,
  compared via `hmac.compare_digest`). `/diag` exposes host details
  (hostname, kernel, memory, disk, tor bootstrap state) — exactly the point
  of a diagnostics service, but only deploy it on an address you treat as
  secret, or behind `--client-auth`, or with `--token`.
- The dashboard fetches `/diag` with `location.search` forwarded, so
  `http://<onion>/?token=...` works in a browser.

### D7 — anonymity/stealth measures (and their limits)
- v3 onion services only (`HiddenServiceVersion 3`). v3 descriptors are
  fetched via rendezvous by clients that already know the address; they are
  not published to HSDir directories. Discoverability ≈ knowing the address.
- **Client authorization** (`--client-auth <base32-pubkey>`, repeatable):
  writes `descriptor:x25519:<key>` files into
  `<HSdir>/authorized_clients/`. Format verified against the Tor Project
  spec (`rend-spec`/`restricted-discovery`) — 52-char base32, x25519
  *public* auth key of the client. With this on, even address-holders
  without the paired private key cannot fetch the descriptor. Note: the
  installer writes the file *after* tor created the HS dir, then restarts
  tor. This path is implemented and unit-tested for format validation, but
  **not yet exercised against a real authorized client** (§6, OQ-1).
- Intro-point DoS defense enabled (`HiddenServiceEnableIntroDoSDefense 1`).
- Everything binds `127.0.0.1` only (Socks, Control, app). Nothing listens
  on a LAN interface. Verified with `ss -ltn`.
- systemd unit sandboxing for the app: `ProtectSystem=strict`,
  `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service`, no
  capabilities, `PrivateTmp`, `PrivateDevices`, `UMask=077`. The app needs
  read access to tor's data dir, hence `ProtectSystem=strict` (read-only,
  not black-holed) is the right choice, not `InaccessiblePaths`.
- Quiet logging: the app logs errors only; installer logs to a 0600 file.
  Tor's own logs stay at notice level. If your threat model includes
  local log readers, rotate/shred `/var/log/onionlab-install.log` — the
  onion address is in it.
- **Not done (deliberately):** onion address rotation, multiple onion
  service instances, `NumIntroductionPoints` tuning (defaults kept — fewer
  intro points slightly reduce anonymity set/robustness trade-offs; leave
  defaults unless you have a reason).

### D8 — "always up-to-date" strategy
deb-family: official Tor Project apt repo (signing key fingerprint
`A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89` hardcoded; `--no-tor-repo`
escapes hatch). rpm/pacman/zypper/apk: distro packages (Fedora's is
current; Arch's is current; Debian's is not, hence the repo). `update.sh`
upgrades tor via the package manager, refreshes the app copy from the repo
checkout, restarts, then runs doctor. Not implemented: automated unattended
upgrades scheduling — the host's own package automation should cover tor
once the repo is configured.

## 3. Bash traps encountered live (would have bitten a rewrite too)

- `readonly VERSION="0.1.0"` + `. /etc/os-release` (which sets `VERSION=`)
  → "readonly variable" death. Renamed to `ONIONLAB_VERSION`. Never use
  common os-release variable names in shell that sources it.
- `(( 0 )) && cmd` at the **end of a function** poisons the function's
  return value; under `set -e` in the caller this aborts the script. A
  `(( ENABLE_SSH )) && log ...` in `write_torrc` killed the installer on
  the first real run. Rule used now: `if` form for arithmetic gates,
  never `((x)) && cmd` in tail position.
- `pkill -f <pattern>` where the pattern appears in the *invoking* command
  line kills your own shell (hit three times during testing — including
  once where the pattern legitimately matched the launcher line). Use PID
  capture or the `[-]` bracket trick, and never launch+kill in the same
  command line that spells the pattern.
- `sudo ./script.sh` fails with "command not found" if the script lost its
  exec bit — obvious, but it will look like a PATH problem.

## 4. Cross-distro variance table (what actually differs)

| aspect            | Debian/Ubuntu        | Fedora (tested)      | Arch      | Alpine     |
|-------------------|----------------------|----------------------|-----------|------------|
| tor user/group    | debian-tor           | toranon (in defaults-torrc, not the unit!) | tor | tor |
| /var/lib/tor      | package pre-creates  | **nothing creates it** — installer must | package | package |
| torrc drop-ins    | none — %include path | /etc/tor/torrc.d/*.conf already included | none | none |
| init              | systemd              | systemd              | systemd   | OpenRC     |
| tor currentness   | distro stale → use Tor repo | distro current | current   | current    |

Only Debian/Ubuntu (via repo) and Fedora (live) have been exercised. Arch,
Alpine, and the OpenRC paths are reasoned but **untested** (§6).

## 5. Test evidence (2026-12-14, Fedora 43, tor 0.4.9.16, kernel 6.18)

Environment: QubesOS AppVM, systemd, passwordless sudo, two *unrelated*
user-space tor instances already running (relay + client) — the system tor
service was disabled and unused before install. All tests used the system
tor service only; the user's instances were never touched.

1. **Full install** (`sudo ./install.sh -y`): succeeded after the bug fixes
   below; onion address published; bootstrap waited to 100% via control
   port; app started; **self-test passed** (installer fetched /healthz
   through the onion).
2. **Doctor**: 9 ok / 0 failed / 0 warnings, including control-port cookie
   auth and HTTP-over-tor checks; `curl` to check.torproject.org through
   the SocksPort confirmed exit connectivity.
3. **Endpoint verification over the real network**:
   - `/healthz` → 200 `ok` via `curl --socks5-hostname`.
   - `/selftest` → `{"ok": true, "latency_seconds": ~2}` (app fetches its
     own /healthz through tor; exercises the hand-rolled SOCKS5 client).
   - `/diag` → valid JSON with `onion_address`, bootstrap 100,
     `circuit_established=1` (proves app→control-port cookie auth works).
4. **Watchdog fault injection**: `systemctl stop onionlab` → watchdog run →
   detected, restarted, recovered → `/healthz` over tor 200. Watchdog
   exit codes 0 in both healthy and recovered states.
5. **update.sh**: ran clean; tor upgrade was a no-op (already current); app
   copy refreshed; services restarted; doctor green afterwards. (Note: its
   doctor step can race tor's restart and show a transient bootstrap WARN —
   harmless, see §6 OQ-6.)
6. **Uninstall/reinstall**: default uninstall removed app, units, user,
   env, drop-in fragment; tor stayed active with distro config; onion
   identity preserved at `/var/lib/tor/onionlab`. Reinstall (`-y -q`, quiet
   mode prints *only* the URL) **re-attached to the same .onion address** —
   identity persistence verified.
7. **Earlier isolated-network test** (pre-install): temp torrc on ports
   29050/29051, everything in /tmp, same three endpoints over the live
   network. This is where the cookie-before-HSdir ordering bug and the
   0700 HS dir issue were caught.

Bugs found and fixed during live testing, in order:
1. `readonly VERSION` vs os-release collision (§3).
2. `((x)) && cmd` tail-position set -e abort (§3).
3. Cookie path inside HS dir — unwritable before HS dir exists (D3).
4. Missing `/var/lib/tor` on Fedora — tor died on first start (D3).
5. Readability fallback missed traversal `x` on `/var/lib/tor` itself (D4).
6. Watchdog firing mid-install and restarting a bootstrapping tor (D5).
7. Doctor version check parsed all four lines of tor's banner; bootstrap
   matcher expected `DONE`, tor emits `TAG=done` (both cosmetic).

## 6. Open questions and issues for the next auditor

- **OQ-1 (highest value):** `--client-auth` is implemented and format-
  validated but never tested end-to-end with an actual authorized client.
  Test: generate a client keypair (e.g. via `ONION_CLIENT_AUTH_GENERATE` on
  a control port, or OpenSSL per the Tor community docs), install the
  `.auth` service-side, configure a client `.auth_private` in
  `ClientOnionAuthDir`, and confirm (a) authorized client reaches /healthz,
  (b) an unauthorized client gets descriptor-fetch failure. Also check the
  installer's restart-then-wait flow under client auth (the address should
  not change).
- **OQ-2:** Debian/Ubuntu path is designed but untested here (no such
  machine available). Particular risk: the Tor Project repo setup (keyring,
  `VERSION_CODENAME` for the sources.list line — uses `${VERSION_CODENAME
  :-stable}`, which may be wrong on unknown derivatives), and
  `SupplementaryGroups=debian-tor` path. Same for Arch/Alpine/OpenRC.
- **OQ-3:** `--token` is implemented but was not exercised in the live run
  (no `--token` flag used during the install test). The code path is
  `hmac.compare_digest` + `EnvironmentFile` (read by PID1, root-only file);
  verify: 401 without token, 200 with `Authorization: Bearer` and with
  `?token=`, and that the dashboard works via `/?token=`.
- **OQ-4:** Duplicate torrc option warnings ("Option 'CookieAuthFile' used
  more than once...") are expected on Fedora because the distro defaults
  also set cookie options; last value wins and ours is last (verified: the
  cookie lands at our path and the distro's is not created). If a future
  tor version turns these into errors, the drop-in must unset the
  defaults instead (tor has no "unset" — you'd have to write the cookie
  options to a file loaded *before* defaults, which is not possible; you'd
  instead reuse the distro cookie path and grant access to it).
- **OQ-5:** tor on this Fedora box runs as `toranon` with group `toranon`;
  `detect_tor_group` finds the group from the cookie file's group. If a
  distro ever runs tor as root (no User anywhere), TOR_GROUP will be empty
  and the ACL/copy fallbacks engage — that path was exercised once (before
  the toranon discovery) and worked down to the copy fallback, but note it
  logged a WARN because `/etc/onionlab/onion.address` is only a fallback
  for the *address*; the control-port cookie would still be unreadable and
  bootstrap diagnostics would degrade to WARN. Consider a `chgrp`-based
  cookie fix if this ever matters.
- **OQ-6:** `update.sh` runs doctor immediately after restarting tor; the
  bootstrap check can WARN transiently. Either sleep/bootstrap-wait before
  doctor, or accept the noise (current behavior). Similarly the
  watchdog's bootstrap tolerance means a tor stuck at 50% forever will
  never be restarted by it — deliberate trade-off (restart loops during
  bootstrap are worse); the human decides via `doctor.sh`.
- **OQ-7:** The installer is idempotent in practice (re-run verified) but
  re-running does not re-detect an existing client-auth/token config; flags
  are per-run. Decide whether flags should persist in a state file.
- **OQ-8:** The hand-rolled SOCKS5 client in `hs-app.py` sends
  `GET /healthz HTTP/1.1` with `Connection: close` and reads to EOF. Fine
  against our app; against a future app that streams, revisit. Also the
  SOCKS5 reply-address consumption assumes single-`recv` semantics for
  fixed-length fields — acceptable on a stream socket in practice, but a
  hardening pass could loop until the expected byte count.
- **OQ-9:** Secrets hygiene: the onion *private key* lives at
  `/var/lib/tor/onionlab/hs_ed25519_secret_key` (0600 daemon-owned) and the
  address is written into `/var/log/onionlab-install.log` (0600). If the
  host is multi-admin, treat the log as sensitive. `--purge` destroys the
  key; there is no backup/export command — consider one if addresses are
  meant to be long-lived.
- **OQ-10:** Anonymity caveat worth restating: a selftest/diag request
  through the SocksPort builds real tor circuits, which is exactly the
  point, but the *dashboard* polling every 10s generates continuous onion
  traffic patterns. For a stealth deployment, increase the poll interval or
  remove the JS auto-refresh.
- **OQ-11:** `doctor.sh`/`update.sh` assume the repo checkout still exists
  at the original path. The installer copies the app and watchdog into
  `/usr/local/lib/onionlab` but doctor lives only in the repo. Consider
  installing doctor alongside the app for repo-less hosts.

## 7. Current deployment state on this machine (if you inherit it)

- onionlab installed and healthy; address (test instance, rotate freely):
  `ecdfvryq5jwxjwntzvhojta6n7oaf4vbo5qhnjml37zf5pkjxkb67xid.onion`
- systemd: `tor.service` (Fedora's, now enabled — was disabled before),
  `onionlab.service` (enabled), `onionlab-watchdog.timer` (active).
- tor fragment: `/etc/tor/torrc.d/onionlab.conf`; app: `/usr/local/lib/onionlab/hs-app.py`;
  env: `/etc/onionlab/onionlab.env`; marker: `/etc/onionlab/installed`;
  installer log: `/var/log/onionlab-install.log` (0600).
- Two pre-existing user-space tor processes (relay + client under
  `~/.legalprivacy/`) are unrelated; ports 41185/19150/19051 — do not
  collide with them when changing ports (system ports used: 9050/9051/8085).
