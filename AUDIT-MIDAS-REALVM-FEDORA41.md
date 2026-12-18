# Real-VM test: Fedora 41, SELinux enforcing (godlike2g) — 2026-12-17

First real-VM install test. Box: Godlike.host Nitro 1, Fedora 41 Cloud
Edition, SELinux **enforcing**, fresh/unused. Wizard answers: demo,
circle captcha with custom look (closed task, star/hexagon/diamond,
gradient, high clutter), sqlite auth, login=both, usernames=assigned,
firewall yes, auto-updates yes, bridges=none + `--allow-direct`
(no bundle built this run).

Owner verdict (Ason): anything that does not work automatically at
this point is a failure in our software. Both findings below are
that: a fresh supported-distro VPS should install clean with no
manual intervention.

## HIGH VERIFIED — install fails on SELinux-enforcing Fedora: tor never starts

`install.sh -y --allow-direct` fails at `systemctl restart
onionlab-tor.service`. Tor dies:

```
[warn] Couldn't open "/run/onionlab-tor/control.authcookie.tmp" for writing: Permission denied
[err] Error creating control cookie authentication file.
```

Root cause chain, verified on the box:

1. The unit sets `NoNewPrivileges=yes`. SELinux denies the
   `init_t -> tor_t` transition under NNP:
   `AVC denied { nnp_transition } scontext=init_t tcontext=tor_t`.
   Tor therefore runs as `init_t`, not `tor_t`.
2. The installer adds fcontext rules (`tor_var_run_t`,
   `tor_var_lib_t`, `tor_etc_t`) and reports "SELinux: tor instance
   paths labelled", but existing directories are never
   `restorecon`'d — `/var/lib/onionlab-tor` stayed `var_lib_t`
   until manually relabelled.
3. `RuntimeDirectory=onionlab-tor` is recreated by systemd on every
   start with `var_run_t`, not the fcontext label, so the control
   cookie write is denied even after a manual restorecon.
4. After fixing 2+3 by hand, tor then dies on
   `/var/lib/onionlab-tor/lock`: `AVC denied { read write }
   scontext=init_t tcontext=tor_var_lib_t` — the NNP transition
   denial (1) is the underlying blocker.
5. `SELinuxContext=system_u:system_r:tor_t:s0` in a drop-in does
   not fix it while NNP is set (203/EXEC, Operation not permitted).

Workaround that got tor running (manual drop-in, not a fix):
`NoNewPrivileges=no` + `ExecStartPre=+/usr/sbin/restorecon
/run/onionlab-tor`, plus one manual `restorecon -R
/var/lib/onionlab-tor`. With that, tor bootstrapped 100%, onion
published, app answering, reinstall completed clean.

Fix direction: decide the SELinux model deliberately. Either drop
`NoNewPrivileges` for the tor unit on SELinux systems so the
standard tor policy transition happens (and restorecon state +
runtime dirs at install and every start), or keep NNP and label
everything for `init_t` (fragile, wrong). Also: installer must
verify tor actually started and say why not, instead of reporting
"paths labelled" and failing later. Add an SELinux-enforcing
Fedora/Rocky install to CI evidence; container tests cannot catch
any of this.

## MEDIUM VERIFIED — stock Fedora Cloud image blocked by LLMNR listener

First install attempt refused:

```
[ FAIL ] these services listen on public addresses:
    - port 5355 (systemd-resolve)
    - port 5355 (systemd-resolve, UDP)
```

LLMNR (Link-Local Multicast Name Resolution, UDP/TCP 5355) is on by
default in systemd-resolved on the Fedora Cloud image. The refusal
is correct behaviour for a random public service, but LLMNR is a
stock, predictable listener on a supported distro: the installer
should handle it automatically (disable LLMNR in resolved.conf.d
as part of hardening, or explicitly offer/apply that) instead of
dead-ending a fresh install. Manual fix used:
`/etc/systemd/resolved.conf.d/no-llmnr.conf` with `LLMNR=no` +
restart systemd-resolved.

## What worked

- Wizard: all questions answered as intended; config written and
  validated. Captcha custom-look loop re-asks on invalid input
  (first attempt shifted answers, clutter validation caught it).
- Firewall default-deny, only 22 open; SSH key-only enforced;
  kernel hardening; journal volatile; update + watchdog timers
  active; app on Unix socket only.
- After the manual SELinux workaround: onion published, demo live,
  second install run clean and idempotent.

## Not yet tested on this box

Bundle/bridges path (this run was direct), client-auth
add/revoke, bridge kill mid-update, uninstall restore, reboot
return (the runtime-dir label bug would bite again on reboot
without the drop-in), Rocky, Debian no-Python, Alpine/OpenRC.
