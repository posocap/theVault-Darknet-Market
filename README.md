# onionlab

**New here? Start with [QUICKSTART.md](QUICKSTART.md)** — six steps from a
fresh VPS to a working `.onion` site. Everything else (customizing, your
own address, replacing the demo, day-to-day use): [GUIDE.md](GUIDE.md).

One command turns a fresh Linux VPS into a hardened Tor v3 onion service:
a demo site (hello world, captcha-protected registration and sign-in) on a
dedicated, sandboxed tor instance, plus host hardening (firewall, SSH,
automatic updates, time sync). Every part of the site is replaceable —
customize your copy locally with the wizard, then deploy.

Supported: Debian 12/13, Ubuntu 22.04/24.04 (and derivatives), Fedora,
RHEL/Rocky/Alma 9+ (via EPEL), Arch, openSUSE, Alpine. systemd or OpenRC.
Python ≥ 3.9 (installed automatically if missing).

## Quick start

On your computer (optional, but this is where you make it yours):

```sh
python3 wizard.py            # choose site, captcha, accounts, hardening; offers a bundle
python3 wizard.py preview    # look at it on http://127.0.0.1:8080
python3 wizard.py bundle --target debian:13    # offline packages (needs podman or docker)
```

The **offline bundle** (`bundle/`) holds every package the server needs, for
its exact distribution, version and CPU, so the server downloads nothing: its hosting provider does not
see it fetch tor or contact torproject.org. (A provider that inspects the
VM itself can still see what is installed; see AUDIT.md §1.) It is built in a throwaway
container of the target system, through your local Tor if it is running
(9050/9150, or `--proxy`), with a random set of everyday decoy packages
downloaded in the same batch so the download seen here does not match the
server. It also carries spare bridges. Supported: Debian, Ubuntu, Fedora,
Rocky, AlmaLinux, CentOS Stream; other systems install online.

On the server (copy the whole directory, bundle included, e.g. `scp -r` or
`rsync` over SSH):

```sh
sudo ./install.sh            # shows what it will do, asks once
sudo ./install.sh -y -q      # unattended: prints only the onion URL
```

The installer refuses anything that would weaken the protection unless
you say so explicitly; each of these flags names what it accepts:

| flag | accepts |
|---|---|
| `--allow-direct` | no offline bundle (the server downloads packages and bridges itself), or `bridges = none` (direct Tor connections) |
| `--allow-weaker` | a system that cannot apply the full sandbox/firewall/log protection (containers, OpenRC, no nftables); the gaps are listed |
| `--stop-system-tor` | stopping the distribution's own tor if it runs (restored on uninstall) |
| `--public` | an existing service with no client keys and no recorded access mode is public |
| `--allow-old-bundle` | a bundle older than 180 days, or older than the last one installed |
| `--purge-old-logs` | deleting system logs written to disk before installing |

SSH must already accept your key: the installer never allows password logins
and stops before changing anything if no administrator has a usable key.
Bundles must be signed with the SSH key you log in with (the wizard does it).

The installer is idempotent: re-run it after changing `config/onionlab.ini`
or `site/` to apply the changes. It keeps the same onion address.

## Day-to-day

```sh
sudo onionlab status                  # health report (local checks only)
sudo onionlab address                 # print the onion address
sudo onionlab client-auth add         # make the service private; prints a key
sudo onionlab client-auth list|remove NAME
sudo onionlab update                  # tor + security updates now (also daily)
sudo onionlab uninstall [--purge] [--remove-packages]
```

A watchdog (every 5 minutes) restarts what is broken, restarts tor after it
was upgraded, and restores the firewall if another tool flushed it.

## Private services (client authorization)

`sudo onionlab client-auth add --name alice` generates a key pair, keeps
only the public half on the server and prints the private half once. Give
it to Alice: Tor Browser asks for it when she opens the address. Anyone
without a key cannot even fetch the service descriptor. You can also pass
an existing public key: `onionlab client-auth add --name bob <BASE32KEY>`,
or authorize at install time with `--client-auth generate` / `--client-auth KEY`.

Before tor loads client files, onionlab proves tor accepts every one of
them (tor itself silently ignores bad files and would serve the site
publicly); if it cannot, nothing is published.

## Vanity addresses and identity backups

Generate a vanity key **on your own computer** (never on the server):

```sh
python3 wizard.py vanity mysite      # keys land in ./identity/mysite….onion/ (mode 0700)
```

This builds [mkp224o](https://github.com/cathugger/mkp224o) 1.7.0 in a throwaway
container (no compiler needed), downloading it through your local Tor and
refusing it unless it matches a pinned SHA-256 (the release is signed by its
author, key `5ADE4BE94F65E3C9BCBDD7D89BADDA2DAF6F01A8`). Each extra character
takes about 32 times longer: 6 characters take minutes, 7 about an hour, 8 a
day or more.

The simplest way to use it: set it in the configuration (the wizard does this
when you pick "existing" or "vanity"), and every install uses it:

```ini
[tor]
identity = identity/mysite….onion
```

Or pass it by hand, at install time or later on an installed server:

```sh
sudo ./install.sh --identity ./mysite….onion/       # at install time, or later:
sudo onionlab identity import ./mysite….onion/      # old key is backed up first
sudo onionlab identity export /root/onion-backup    # back up the current identity
```

The import derives the public key from the secret key and checks it
against the address before touching the running service, and only reports
success once tor has published the new address. Keep exported keys offline:
whoever holds them can impersonate your service.

## Bridges (hide Tor use from your hosting provider)

`sudo ./install.sh --bridges auto` (or `[tor] bridges` in onionlab.ini) makes
the service's tor reach the network through obfs4/webtunnel bridges, so the
provider no longer sees connections to public Tor relays. `auto` fetches and
tests bridges from bridges.torproject.org; `manual` uses lines you obtained
yourself (most discreet; pair it with `[host] tor_repo = no`). Needs
`lyrebird`/`obfs4proxy`, packaged on Debian/Ubuntu (via the Tor repository).
Bridges that stall tor's bootstrap are dropped and replaced automatically
(up to 4 sets at install; the watchdog does the same later). With an offline
bundle, `auto` uses the bundle's spare bridges and the server never contacts
bridges.torproject.org.

## Kernel and log hardening

`[host] kernel_hardening = yes` applies hardened kernel settings (including
TCP timestamps off, which would otherwise expose uptime and clock skew) and
disables crash dumps, which could write the onion key to disk.
`volatile_logs = yes` keeps system logs in memory only, for at most 2 days.

## Updates through Tor

`[host] updates_via_tor = yes` (default): the daily update starts a separate,
short-lived tor client (same bridges, its own state) and sends every package
download through it. If it cannot connect, the update is skipped, never made
directly. The distribution's own update timers are switched off because they
would fetch directly; `onionlab uninstall` turns them back on.

## What the installer does

| area | what | opt out |
|------|------|---------|
| tor | a **dedicated instance** (`onionlab-tor`): own user, data dir, unix control socket; `SocksPort 0` — it only hosts the service. The distribution's tor and `/etc/tor` are never touched. On Debian/Ubuntu tor comes from deb.torproject.org (signing key fingerprint verified). | `--no-tor-repo` |
| DoS | intro-point rate limits, proof-of-work defense (tor ≥ 0.4.8), per-circuit stream limits, per-circuit HTTP rate limits, bounded connections, slowloris deadlines | `[tor]`, `[app]` in onionlab.ini |
| app | runs as `onionlab-app` on a Unix socket only tor can open (no TCP port), with **no network access at all** (systemd `PrivateNetwork` plus a firewall rule for its uid) | — |
| firewall | nftables table `inet onionlab`: inbound default-deny, SSH stays open (configured ports and your current session's port are detected); no forwarding; only system accounts (root, tor, the update client, apt, time sync) may send traffic off the machine. Refuses to run if other public TCP/UDP services would be cut off. | `--no-firewall`, `--allow-port` |
| SSH | key-only logins, always (`AuthenticationMethods publickey`; passwords and keyboard-interactive off); the installer refuses to run until an admin has an authorized key; validated with `sshd -t`; post-quantum key exchange preferred | — |
| updates | daily: tor upgrade + the distribution's security updates; tor restarted when upgraded | `--no-auto-updates` |
| time | enables chrony if no time sync runs (tor needs a correct clock) | `--no-time-sync` |
| relay check | refuses to install on a host running a public Tor relay | `--allow-relay-host` |

## Anonymity notes

- The app sends no `Server` or `Date` header (no software banner, no clock
  skew fingerprint), loads nothing from other sites, and has no outbound
  network access at all.
- Health checks never connect to the service through Tor (self-connections
  form a recognizable circuit pattern); they use tor's control socket and
  the app's local socket only.
- Anything else listening publicly on the server shares its IP address
  with the service. `onionlab status` warns about such listeners.
- Post-quantum: SSH prefers hybrid ML-KEM/NTRU Prime key exchange where
  OpenSSH supports it; tor uses hybrid ML-KEM TLS to relays when built with
  OpenSSL ≥ 3.5 (`onionlab status` tells you). Tor's circuit and onion-service
  handshakes are not post-quantum yet — that comes with future tor releases,
  which the update timer installs. Details: AUDIT.md §2.11.
- onionlab protects the *service's* location. It does not protect you if
  the server itself is compromised, from a global passive adversary, or
  from what you publish. Read `site/README.md` before customizing.

## Customizing

See [site/README.md](site/README.md): replace the captcha, the account
backend (e.g. your own database), the templates, or the whole site with any
WSGI app — or serve a static website.

## Development

```sh
python3 -m unittest discover -s tests/unit        # fast unit tests
tests/integration/run.sh debian                   # full install in a podman container,
tests/integration/run.sh fedora                   # tested against the live Tor network
```

Design notes, threat model and test evidence: [AUDIT.md](AUDIT.md).

## License

MIT — see [LICENSE](LICENSE).
