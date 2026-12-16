# Midas round-3 audit — bdd1653 (code 07bea28)

88 unit tests pass executed; targeted reproductions run. Integration/SELinux-enforcing not run by me; AUDIT §5 claims Debian13/Fedora43 pass.

## §7 verdict summary
FIXED: ChatGPT-1 SAFECOOKIE/pinned cookie; Muse-10 watchdog version/timeout; wizard CPU; HTTP head-limit/header/empty-Host; static index containment; login throttle/cap/rehash (residuals below); captcha PNG bound.
PARTIAL: nearly everything else — bundle parity/replay, access mode, SSH proof, direct gates, watchdog refresh, lock/firewall recovery, uninstall, update proxy, firewall, logs/config, identity, bundle/wizard/SELinux/distro, OpenRC egress, HTTP response.
OPEN: hardening residuals, PATH/env, pre-existing users/symlinks, ambient proxy (partly), web response/auth/captcha residuals.

## Findings most severe first
1. HIGH VERIFIED Watchdog firewall restore races install/update/uninstall, outside lock, save_state stale: can resurrect state.json/table after uninstall, overwrite provenance. ops.py:219-244, cli.py:122-131. Fix try-lock/report-only or firewall lock + reload-merge, suppress during install/uninstall.
2. HIGH VERIFIED install.sh verifier not parity: signer set root+SUDO_USER only vs Python all admins; shell accepts expiry/principals/restrict/StrictModes-unsafe/locked-root keys Python rejects = root code exec on refused signature; version prefix match looser. install.sh:49-86, host.py:370-417, offline.py:99-107. Fix one signer derivation, identical version rule.
3. MEDIUM-HIGH VERIFIED SSH proof residuals: AllowUsers alice@host counts anywhere (reproduced), expiry/PAM/algorithms/Match AuthorizedKeysFile unevaluated, forced-commands-only loosened to prohibit-password, manual sshd reload returns true, probe warn-pass. host.py:295-584.
4. MEDIUM VERIFIED Future-dated bundle passes freshness, poisons bundle_created max() permanently wedging installs; fresh server replay ≤180d. offline.py:91,122-123, install.py:486-492, install.sh:73-75.
5. MEDIUM VERIFIED Bundle closure proof in build container with deps installed, not bundle-alone; RPM proof gpgcheck=0, empty keys build then server Fatal. bundle.py:141-192. §2.10c overstated.
6. MEDIUM VERIFIED Vanity: unpinned debian:13 pulled direct even with proxy, build toolchain unpinned trusted with secret key, --network host, --proxy any scheme socks5 DNS leak, warn-only direct. vanity.py:38-119.
7. MEDIUM VERIFIED Bundle builder workdir 0755 manifest bridges readable + race-modify before signing; image pull socks5h unverified/digest may empty; Moat curl UA up to 6 requests; --out rmtree manifest dir symlink unchecked. bundle.py:240-330.
8. MEDIUM VERIFIED Control client unbounded readline/reply/events, fresh deadline per line: compromised tor hangs/OOM root watchdog/status/update. torctl.py:74-122.
9. MEDIUM VERIFIED System tor detection unit-name only: tor@instance/manual/container/user tor missed; OpenRC no pre-mask. install.py:334-533.
10. MEDIUM VERIFIED Direct gates install-time only: edit bridges=none/updates_via_tor=no post-install = direct update, no consent. ops.py:472-543.
11. MEDIUM VERIFIED Update guard stop-failure unguard with tor alive = proxy for all local; port squat DoS. torclient.py:108-190.
12. MEDIUM VERIFIED Firewall residuals: root/resolver egress, connected UDP missed, DHCP any process, unsupported proceeds allow-weaker. host.py:84-770.
13. MEDIUM VERIFIED Uninstall verification narrow: stop/disable failures ignored, processes/guard/users/timers/chrony/sshd not verified, OpenRC running jobs not stopped. ops.py:555-716.
14. MEDIUM VERIFIED Hardening: /run drop-ins override zz-, bpf_disabled 2 lowered 1, config-off no live restore, remove sysctl --system re-overrides, state-loss prior=hardened, purge-old-logs misses files. hardening.py.
15. MEDIUM VERIFIED Pre-existing users/groups trusted incl onionlab-web members socket access; _copy_tree symlink follow 0644; write_file predictable hardlink; staging rmtree symlink. install.py:31-108, common.py:192-230.
16. MEDIUM VERIFIED Identity: backup deletes old first, second-resolution collision, rollback only wait/control, sequential writes, client-remove mode no rollback. identity.py, ops.py:367-467.
17. MEDIUM VERIFIED Web: 8MB cap bypass WSGI write() reproduced 9MB, buffering; header CRLF injection reproduced, server errors no security headers, HEAD body; login throttle victim lockout/eviction/64KB keys/hash queue unbounded/race; captcha unbound/evictable/render cache; OpenRC app no sandbox/firewall dependency/resource caps, boot firewall failure silent egress.
18. LOW Wizard default bridges none contradicts auto default, unknown sections ignored, persist tmp, LOG_DIR symlink; SELinux fcontext provenance/run-dir/permissive, distro/init residuals; PATH /usr/local first, clean_env keeps HOME/TMPDIR/OPENSSL_CONF/SSH_AUTH_SOCK, run timeout orphans, install.sh PATH/os-release source; numeric config, scrypt bounds, captcha secret instability/PNG lax, static 10MB vs server 8MB 500.

## Leak pass
Install bundle: no downloads; direct gated. Residual package scripts before firewall, manual tor, chrony NTP, webtunnel DNS/SNI. Update separate bridges/guarded, residuals stop-failure/post-install none/resolver. Watchdog bundle spares no Moat/probing, race resurrect. Uninstall repo before timers, race/verify. Operator bundle/vanity above. Visitor: no Server/Date/onionlab string, but default demo fingerprintable pages/CSS/routes/cookies/headers/captcha family/timing constants — document or randomize.

## Checked clean
SAFECOOKIE/pinned cookie, update separation, bridge grammar, no probing, client-auth live verify, mode missing refusal, version compare, forward-drop/digest, SSH fatal, uninstall yes/recorded users/repo-before-timers, Python bundle signature/inventory/arch/gpgcheck/staging, install.sh no direct fallback, hardening values, identity validation, settings bounds, unix socket PROXY, parser, static containment, CSRF/sessions/SQL/captcha single-use, no access log.

## Unsupported claims
§2.10c bundle-alone proof; §2.5/README no network at all on OpenRC boot-failure; §2.6 captcha stale (circle default); rate-limit UNKNOWN bucket; §5 Alpine not rerun round3; server docstring 127.0.0.1 stale; wizard auto default vs none.

## Owner decisions
Release gate on watchdog race + install.sh parity? Dedicated bundle signer vs SSH keys (OQ-4). Demo fingerprinting acceptable or randomize? SELinux enforcing + Rocky + no-Python Debian release tests. Provider visibility language.
