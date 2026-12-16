# Muse re-audit — 7030d20 (round-2 fixes)

Verified: fresh clone HEAD 7030d20, 73 unit tests pass (executed), targeted reproductions run. Integration e2e not run by Muse (commit message says pending).

## Closed (core)
- #4 update tor own user/dir, sandboxed transient unit.
- #8 app unix-socket only, PROXY mandatory, PrivateNetwork/AF_UNIX. Residual: PROXY UNKNOWN shared rate bucket; TCP preview loopback trust by design.
- #1 core: SSH-signed manifest+SHA256SUMS vs admin authorized_keys, unlisted/symlink anywhere rejected, dnf gpgcheck=1/no-keys Fatal, tor fingerprint rechecked, sources generated. Reproduced rejections.
- #6 core: verify live HS dir no copy/chown, ExecStartPre/ExecReload/OpenRC, private+no-clients Fatal, client-add rollback. Reproduced fail-closed root-owned .auth.
- #11 headline: disabled_updaters split, re-enabled+unmask on uninstall.
- Supp.1 PT-missing Fatal (reproduced), no bridges Fatal. Supp.2 update gated install_complete + admin flock. Locking added. Weaker-platform gate --allow-weaker. Probing deleted, random bridge selection, Moat 1 request generic UA, bridges=auto default, no-bundle Fatal without --allow-direct. Bridge private/metadata/duplicate rejected (reproduced). Wizard CPU crash fixed. Open-shape captcha.

## Still high / partial — fix next
1. Watchdog bridge refresh still dead on systemd (supp.4 OPEN): IPAddressDeny any/localhost + ProtectSystem strict, /etc/onionlab read-only, OSError uncaught ops.py:276-290. Only log path fixed.
2. bridges=none bypasses --allow-direct gate: direct Tor, no acknowledgement. Bundle-builder still direct on warning.
3. Pre-installed distro tor still never masked/disabled/warned; mask failure check=False proceeds; OpenRC no mask equivalent. #2 partial.
4. SSH key detection unchanged: cert-authority/from=/revoked false positives -> lockout (reproduced), primary-group/sudoers.d missed, PermitRootLogin unconditional, Match unevaluated, custom sshd reload unverified. Harden-before-publish + sshd -t Fatal + reload Fatal closed.
5. Signed bundle replay: no expiry/monotonicity; any admin key signs incl restricted keys options stripped; install.sh vs Python signer sets differ; install.sh arch unchecked, malformed version passes.
6. Update proxy guard applied after bootstrap (presence/timing window); updates share service bridges; stale state bridges vs manual config; zypper/apk env-only proxy (systemd sandbox turns direct into failure, OpenRC silent direct possible).
7. Firewall: forward chain absent, other local egress free, UDP inventory absent, SSH all interfaces, existence-only health, stale snapshot, comm spoof, SSH_CONNECTION unvalidated. App-uid output reject + weaker gate closed.
8. #14 hardening.py byte-identical, applied late, old journal not purged, precedence unverified, ptrace/rp_filter can weaken, admin log contains onion address. #16 PATH/env OPEN unchanged. #17 pre-existing users/symlink copy/write_file OPEN unchanged. Supp.7 ambient proxy OPEN.
9. Identity import still non-transactional (identity.py identical), generated key printed after publish, wait_published local descriptor, backups accumulate.
10. Failed reinstall install_complete=False watchdog inert; watchdog cooldown/version prefix; TimeoutStartSec 120; new WatchdogSec=1min verify tor pings all builds or systemd kills tor minutely.
11. Config 0640 root:app = compromised app reads bridge lines; unknown settings ignored (reproduced); bridge echo.
12. Uninstall residuals: compat drop-ins, chrony/crond, purge no --yes, disable check=False no verify, corrupt state default-delete users (update user missing), kept bundle deleted, lock file in STATE_DIR deleted mid-uninstall race.
13. Web #22 OPEN unchanged: slot exhaustion before rate limit, whole-response buffering, static index symlink escape reproduced, static_root/DB containment, no auth throttling, captcha farmable/store eviction/re-render; new circle.py png_decode unbounded decompression + malformed IHDR struct.error, ttl/max_pending unvalidated. ChatGPT HTTP head-delimiter/header-collision/empty Host reproduced OPEN. rp_filter loosening OPEN by design.
14. Bundle-builder mutable tag digest recorded not pinned, --network host root, decoys unchanged. Offline closure: Debian semanage missing from NEEDED, avail drops, no txn simulation, weak deps, system apt/dnf config. Bridge dedupe/diversity/top-up/bad-expiry open (4 identical = 4 slots reproduced). Webtunnel DNS rebinding/servername unchecked. Tor-repo partial-failure provenance, unserved codename fetch. Chrony/firewall ordering. SELinux enforcing unproven, runtime dir label, binary-presence detection. Distro/init Mageia reproduced, unknown mutates first, uninstall init unused. Wizard check app-only, config non-atomic, preview /tmp persists. CLI overrides revert on reinstall, ssh_hardening=maybe ignored.

Verdict: blocker highs mostly closed in core; remaining high-severity paths are watchdog refresh dead, bridges=none bypass, pre-installed distro tor, SSH lockout detection. Medium/low backlog largely untouched. Not zero-high yet.
