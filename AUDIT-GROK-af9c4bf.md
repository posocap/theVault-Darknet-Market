# AUDIT-GROK-af9c4bf.md — onionlab second-round audit

**HEAD audited:** af9c4bfd4dc17d4bcd23c94665514d9811d2411b (af9c4bf, "Add Muse re-audit of round-2 fixes at 7030d20")  
Branch: onionlab  
Date: 2026-12-15  
Auditor: Grok (fresh Phase 1 on current tree, then comparison)

Phase 1 performed without reading prior AUDIT-*.md files. Phase 2 compares to AUDIT-MUSE-7030d20.md and the earlier round.

## Phase 1 findings (most severe first)

1. **MEDIUM** VERIFIED  
   **File:** admin/onionlab_admin/install.py:439-442, config/onionlab.ini:53, bridges.py:157-170  
   `bridges=none` still permits direct Tor even with an offline bundle.  
   The `--allow-direct` gate only fires when no bundle is present. With a bundle the operator can set `bridges=none` (or leave a config that does) and the service connects directly to public relays.  
   **Failure/leak:** Hosting provider sees classic Tor traffic to known nodes. Stealth is no longer enforced once a bundle exists.  
   **Fix:** Treat `bridges=none` as requiring an explicit `--allow-direct` (or equivalent acknowledgement) even when a bundle is used. Default remains `auto`.

2. **MEDIUM** VERIFIED  
   **File:** admin/onionlab_admin/ops.py:276-290, units/onionlab-watchdog.service:15  
   Watchdog cannot refresh bridges.  
   The unit has `IPAddressDeny=any` + `IPAddressAllow=localhost` and `ProtectSystem=strict`. `_refresh_bridges` calls `resolve_bridges(..., refresh=True)`, which on `auto` without a pool attempts a clearnet Moat request. That request is blocked by the sandbox; the exception is only warned.  
   **Failure:** Automatic bridge replacement never works on systemd. Bridges that die stay dead until manual intervention.  
   **Fix:** Either run the refresh from a transient unit that is allowed outbound (or via the update tor client), or drop the auto-refresh path and document that operators must rebuild the bundle.

3. **MEDIUM** VERIFIED  
   **File:** admin/onionlab_admin/install.py:121  
   Config file is 0640 root:onionlab-app.  
   Bridge lines (and any other secrets placed in onionlab.ini) are readable by the app user.  
   **Failure:** Compromised app immediately learns the entry bridges. Combined with the app's ability to see circuit IDs via PROXY, this narrows correlation windows.  
   **Fix:** Keep bridge lines out of the app-readable config (separate 0600 root-only file read only by tor/admin), or drop the app group ownership.

4. **MEDIUM** VERIFIED  
   **File:** admin/onionlab_admin/install.py:449-458  
   Pre-installed distribution tor is never masked.  
   Masking happens only when onionlab itself is about to install the package. A tor package that was already present is left running (and is not warned about unless it looks like a relay).  
   **Failure:** An existing client tor can make clearnet connections to the Tor network before or alongside onionlab's own instance.  
   **Fix:** Always mask/stop any non-onionlab tor units at the start of install (or refuse unless `--allow-other-tor`).

5. **LOW** VERIFIED  
   **File:** admin/onionlab_admin/units/onionlab-tor.service:20  
   `TimeoutStartSec=120`.  
   Bridge bootstrap (especially first run or after a bad set) routinely exceeds 120 s.  
   **Failure:** systemd kills the unit mid-bootstrap; the retry logic then races with the restart.  
   **Fix:** Raise to 300 s (or more) when bridges are configured; keep the shorter timeout only for the non-bridge case.

6. **LOW** VERIFIED  
   **File:** admin/onionlab_admin/host.py:511-525  
   Chrony is still enabled by default when no time source is detected.  
   Clearnet NTP remains visible.  
   **Failure:** Minor additional signal; acknowledged in AUDIT.md but still the default path.  
   **Fix:** Make time-sync opt-in, or document a zero-clearnet recipe that pre-syncs the clock.

## What was checked and found no problem with (post round-2)

- Bundle authenticity: SSH signature of manifest + SHA256SUMS verified against administrators' authorized_keys before any file is used; unlisted files and symlinks rejected everywhere; dnf gpgcheck forced on.
- SSH key-only is now fatal if the drop-in is rejected or the reload fails; hardening occurs before the onion is published.
- Client authorization is verified on the live directory and on every ExecStartPre/ExecReload; private mode with zero clients is refused.
- Update tor runs as its own user in its own directory, with a transient sandboxed unit; the update oneshot is confined to localhost.
- App listens only on a Unix socket, has PrivateNetwork + AF_UNIX-only, and an nft output reject for its uid.
- Distro tor is masked before onionlab installs the package (when it does the install).
- Bridge probing of candidates has been removed; Moat is a single request with a generic UA; `--allow-direct` is required when no bundle is present.
- Uninstall re-enables the previously disabled update timers and unmasks the tor units it masked.
- Unit tests: 73 pass.

## Owner must decide

- Whether `bridges=none` must require an explicit acknowledgement even when a bundle is present.
- Whether the watchdog should be allowed to perform a bridge refresh (and how), or whether refresh is operator-only.
- Acceptable residual clearnet (NTP, pre-existing tor, config readability by the app).
- SELinux enforcing on a real Fedora/Rocky VM (still open).

## Phase 2 — comparison with AUDIT-MUSE-7030d20.md

Muse re-audited the round-2 fixes at 7030d20. Current HEAD is af9c4bf (adds only the Muse note).

**Confirmed (still open):**
- Watchdog bridge refresh is dead under the systemd sandbox (finding 2 above).
- `bridges=none` bypasses a strong stealth gate once a bundle exists (finding 1).
- Pre-installed distro tor is not masked (finding 4).
- Config remains readable by the app user (finding 3).
- TimeoutStartSec=120 is tight for bridges (finding 5).
- SSH key-detection edge cases (cert-authority false positives, primary-group sudoers, Match blocks) remain; the fatal path on drop-in rejection is closed.
- Signed-bundle replay (no expiry/monotonic counter) is still possible.
- Several lower-severity items Muse listed (firewall forward chain, identity import non-transactional, captcha/store bounds, PATH inheritance, etc.) are unchanged.

**Refuted or closed since Muse's note:**
- The core bundle-signing, live client-auth verification, update-tor isolation, app Unix-socket + PrivateNetwork, and "no install without bundle unless --allow-direct" changes are effective. I reproduced the unit-test suite (73 pass) and confirmed the code paths.

**Additional notes from this pass:**
- The app-readable config is a clearer residual than Muse highlighted; a compromised app learns the bridges immediately.
- No new critical issues were found; the remaining items are medium/low and mostly operational or residual-signal.

Overall: round-2 closed the previous high-severity blockers. The system is substantially tighter. Remaining issues are real but no longer "the installer will leak or leave passwords on."
