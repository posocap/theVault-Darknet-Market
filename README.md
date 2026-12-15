# onionlab

Fully automated, cross-distro installer for a Tor v3 hidden-service test
experiment. One command turns a fresh Debian/Ubuntu, Fedora/RHEL, Arch,
openSUSE or Alpine machine into a working onion service running a
diagnostics web app — reachable by tor browser or headlessly via
`curl` through the local SOCKS proxy.

## Design goals

- **Fully automated** — one script, no prompts when run non-interactively,
  post-install self-test proves the full onion path works.
- **Cross-distro** — deb, rpm, pacman, zypper and apk are handled; systemd
  and OpenRC are both supported. On deb-family systems tor is installed
  from the official Tor Project repository so it stays current.
- **Quiet** — progress goes to `/var/log/onionlab-install.log`; the app logs
  errors only to journald. `--quiet` prints just the onion URL.
- **SOTA & hardened** — v3 onion services only, systemd unit sandboxed
  (ProtectSystem=strict, MemoryDenyWriteExecute, SystemCallFilter, no
  capabilities), app runs as an unprivileged system user in a private tmp.
- **Great error handling** — `set -Eeuo pipefail`, ERR trap with line numbers,
  retry with backoff, tor journal excerpt on failure, layered `doctor`.

## Quickstart

```sh
git clone <this-repo> onionlab && cd onionlab
sudo ./install.sh                 # interactive
sudo ./install.sh -y -q           # unattended; prints only the onion URL
sudo ./install.sh --ssh           # also expose local SSH over the onion
sudo ./install.sh --token         # gate /diag + /selftest behind a random token
sudo ./install.sh --client-auth KEY   # restricted discovery (private service)
```

`--client-auth` takes the client's x25519 **public** auth key (52-char
base32) or a full `descriptor:x25519:...` line; only clients holding the
paired private key can then fetch the service descriptor at all. See
[AUDIT.md](AUDIT.md) for the key-format details and caveats.

After install, a watchdog timer re-checks the service every 10 minutes and
restarts it (once) if the onion path breaks. `scripts/doctor.sh` runs a
full health report on demand:

```sh
./scripts/doctor.sh
```

## Test hidden service endpoints

The service listens only on `127.0.0.1:8085`, fronted by tor on port 80 of
the onion address. All endpoints work in a browser (tor browser) or headless:

| endpoint     | purpose                                                      |
|--------------|--------------------------------------------------------------|
| `/`          | human dashboard: live JSON diagnostics, auto-refresh         |
| `/healthz`   | liveness probe (`ok\n`) — use for monitoring                 |
| `/diag`      | machine-readable JSON: tor bootstrap phase, circuit state,   |
|              | uptime, load, memory, disk, onion address                    |
| `/selftest`  | round-trip: the app fetches its own `/healthz` *through      |
|              | tor's SocksPort*, proving the path end-to-end (returns 503   |
|              | if broken)                                                   |

Headless examples:

```sh
ONION=$(sudo cat /var/lib/tor/onionlab/hostname)
curl --socks5-hostname 127.0.0.1:9050 "http://$ONION/diag" | jq .
curl --socks5-hostname 127.0.0.1:9050 "http://$ONION/selftest"
```

## Staying up to date

```sh
sudo ./scripts/update.sh   # upgrade tor via the package manager, refresh
                           # the app copy, restart, then run doctor
```

## Uninstall

```sh
sudo ./uninstall.sh              # removes everything, keeps the onion identity
sudo ./uninstall.sh --purge      # also destroys the onion private key
sudo ./uninstall.sh --remove-tor # also uninstalls the tor package
```

## Troubleshooting

- `./scripts/doctor.sh` checks, in order: tor daemon, version currency,
  SocksPort, control-port cookie + bootstrap phase, onion address, HTTP
  over tor, and (informational) tor exit connectivity.
- Installer failures print the last 15 tor journal lines — port conflicts
  in a pre-existing `torrc` are the most common cause; the onionlab config
  lives in `/etc/tor/onionlab.torrc` included from `torrc`.
- App issues: `journalctl -u onionlab -n 50`.

## Security notes

- The onion service is only reachable by someone holding the `.onion`
  address; v3 descriptors are not distributed via rendezvous directories.
  Add `--client-auth` for a truly private (restricted-discovery) service.
- `/diag` exposes host details (hostname, kernel, memory, disk, tor
  bootstrap state). Use `--token` and/or `--client-auth` if that is too
  revealing for your deployment; `/healthz` stays open by design.
- `--ssh` exposes your local sshd over the onion service; make sure key
  auth is enforced before using it.
- The app binds strictly to `127.0.0.1`; nothing is exposed on the LAN.
- Design rationale, test evidence, and open issues: [AUDIT.md](AUDIT.md).

## License

MIT — see [LICENSE](LICENSE).
