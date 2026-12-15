# AUDIT-GROK-5ddf88f.md — onionlab security audit

**HEAD audited:** 5ddf88fd8ffcb681303ef6ee0c39dd5190729341 (5ddf88f, "Add Muse security audit notes for eed6322")  
Branch: onionlab  
Date: 2026-12-15  
Auditor: Grok (blind Phase 1, then comparison)

Phase 1 (blind) performed on tree at HEAD without reading any AUDIT-*.md. Phase 2 comparison added after.

## Phase 1 findings (most severe first)

1. **HIGH** VERIFIED  
   **File:** admin/onionlab_admin/packages.py:383, bridges.py:89  
   Distinctive User-Agent on clearnet Tor Project fetches.  
   When `tor_repo=yes` (default) and no offline bundle, `_fetch` to [deb.torproject.org](http://deb.torproject.org) uses `User-Agent: onionlab-installer`. When `bridges=auto` and no bundle pool, Moat POSTs to [bridges.torproject.org](http://bridges.torproject.org) use `User-Agent: onionlab`.  
   **Failure/leak:** Hosting provider or network observer sees clear signal that this IP is running onionlab and contacting Tor Project infrastructure. Directly violates anonymity/stealth priority ("hosting provider should not be able to tell the server runs Tor").  
   **Fix:** Use a generic UA (or none), or require offline bundle / `--no-tor-repo` for any install that contacts [torproject.org](http://torproject.org). Prefer offline by default when stealth is primary.

2. **HIGH** VERIFIED  
   **File:** admin/onionlab_admin/host.py:258-267  
   SSH key-only hardening is non-fatal.  
   If `sshd -t` rejects both drop-in variants (PQ kex line and without), code warns, unlinks the drop-in, and returns. Install continues. Later effective check (line 276) is never reached.  
   **Failure:** Install succeeds with password (or other non-key) authentication still enabled, violating "No password-based access to the server, ever".  
   **Fix:** Make drop-in rejection fatal. Refuse install if key-only cannot be enforced.

3. **MEDIUM** VERIFIED  
   **File:** admin/onionlab_admin/units/onionlab-update.service  
   Update oneshot runs as root with essentially no sandbox.  
   No User=, no IPAddressDeny, no ProtectSystem, no SystemCallFilter, etc. (contrast with tor.service and app.service).  
   **Failure:** Compromise of the update path (or a malicious package that the Tor client fetched) yields full root. Update client itself runs as onionlab-tor, but the Python orchestrator is root.  
   **Fix:** Run as a dedicated low-privilege user, or add the same sandbox directives used by the watchdog (at minimum IPAddressDeny + RestrictAddressFamilies + NoNewPrivileges).

4. **MEDIUM** VERIFIED  
   **File:** config/onionlab.ini:43, bridges.py  
   Default `bridges = none`.  
   Tor connects directly to public relays.  
   **Failure:** Hosting provider observes connections to known Tor nodes/ports → clear Tor use. Bridges are opt-in.  
   **Fix:** Document more strongly, or default to requiring bridges / offline+bridges when stealth is the top requirement. (Acknowledged design tradeoff.)

5. **LOW** VERIFIED  
   **File:** admin/onionlab_admin/host.py:460-474  
   Enables chrony (clearnet NTP) if no time service is active.  
   **Failure:** Ordinary traffic, but still clearnet and visible to provider. AUDIT.md notes this as uncovered.  
   **Fix:** Optional, or document that operators who want zero clearnet should pre-sync or accept it.

## What was checked and found no problem with

- offline.Bundle verification (SHA-256 per file, unlisted rejection under pkgs/, distro/version/arch match, no silent downloads).
- tor.verify_clients_loadable (throwaway DisableNetwork tor, info log, requires Loaded line per file, runs as onionlab-tor, never touches real keys).
- server.py HTTP hardening (no Server/Date, strict origin-form, no TE, deadlines, connection cap, per-circuit rate limit via PROXY v1, no access log).
- Firewall SSH port detection (sshd -T + listeners + live sessions + SSH_CONNECTION).
- Dedicated tor instance with SocksPort 0, own user/data/control socket; app IPAddressDeny=any + localhost allow.
- Uninstall removes units, drop-ins, firewall table, SSH hardening, kernel/log drop-ins, users; identity kept unless --purge (intentional).
- Update path has no direct fallback (Fatal if torclient fails).
- Unit tests (63) pass.

## Owner must decide

- Whether offline bundle + bridges should be the only supported stealth path (defaults currently allow clearnet Tor-repo and direct relays).
- Whether SSH hardening failure must abort the install (current code continues).
- Acceptable residual clearnet (NTP, package metadata if not offline).
- SELinux enforcing on real Fedora/Rocky VM (still OQ-1 in AUDIT.md).

## Phase 2 — comparison with AUDIT-MUSE-eed6322.md

Muse audited eed6322; current HEAD includes subsequent commits (offline bundles, key-only SSH always, kernel/crash/log hardening).

**Confirmed:**
- Bundle verification is circular / unsigned manifest (HIGH). Still true: manifest.json hashes are self-referential; SHA256SUMS does not cover the manifest; apt trusted=yes; unlisted files outside pkgs/ not rejected.  
- Stealth is opt-in; Moat + probing leak with distinctive UA (HIGH). Confirmed; still present on non-offline path.  
- SSH hardening can warn-and-succeed with passwords on (HIGH). Confirmed at host.py:258-267.  
- Update tor client shares user and data tree with HS keys (HIGH). Still true (UPDATE_DATA_DIR under TOR_DATA_DIR, same TOR_USER).  
- Unauth loopback SOCKS/HTTPTunnel of update client reachable from app or local users (HIGH). App unit allows localhost; update client binds 127.0.0.1.  
- OpenRC app lacks egress sandbox (HIGH/MEDIUM). Still true (no IPAddressDeny equivalent in OpenRC path).  
- Uninstall leaves some state (distro update timers stay disabled; sysctls return only on reboot) (HIGH). Partially mitigated by later hardening.remove + sysctl --system, but timers still not re-enabled.  
- Update service unsandboxed (MEDIUM). Confirmed.

**Refuted or downgraded:**
- verify_clients_loadable "repairs" the copy it tests (MEDIUM-HIGH). The copy is intentional (never touch real keys); the real files are written with correct ownership earlier. Downgrade: the check is still useful, but SELinux domain mismatch on the throwaway remains a residual.  
- Several SSH residuals around key detection and PermitRootLogin. The later "Key-only SSH always" commit strengthened the drop-in and preflight, but the non-fatal path on -t failure remains.  
- Distro tor bootstraps before disable. Mitigated by dedicated instance + disable, but a short window still exists if the package is installed by onionlab. Downgrade to medium.

**Missed by Muse (found here):**
- Explicit "onionlab-installer" / "onionlab" User-Agents on the clearnet fetches (stronger fingerprint than just the destination).  
- Update service has zero sandbox (Muse noted it as medium but did not emphasize the contrast with other units).

Overall: Muse's highest findings on the non-offline path and the non-fatal SSH hardening remain valid at current HEAD. Offline bundle path closes most package-fetch leaks but is not the default.
