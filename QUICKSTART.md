# Quick start

Six steps from nothing to a working `.onion` site. Steps 1–4 happen on **your
own computer**; only steps 5–6 touch the server.

## What you need

- **Your computer:** Linux or macOS with Python 3, `podman` or `docker`, and
  Tor running (Tor Browser open is enough). Downloads then go through Tor.
- **A server (VPS):** Debian 13, Ubuntu 24.04 or Fedora (tested); Debian 12
  or Rocky/Alma 9 (supported, less tested).
  Use a fresh one that runs nothing else.
- **SSH key login to that server.** Passwords are switched off for good, so
  this must work first.

## 1. Get the files

```sh
git clone -b onionlab https://github.com/posocap/theVault-Darknet-Market.git onionlab
cd onionlab
```

## 2. Make sure your SSH key works

```sh
ssh-copy-id root@YOUR.SERVER.IP     # only if you still log in with a password
ssh root@YOUR.SERVER.IP 'grep -E "^(ID|VERSION_ID)=" /etc/os-release'
```

The second command tells you the server's system and version, for example
`ID=debian` and `VERSION_ID="13"`. You need them in step 3.

## 3. Run the wizard

```sh
python3 wizard.py
```

Answer its questions; Enter keeps the suggested answer. It asks about:

- **your site:** the demo, your own static pages, or your own app
- **the captcha:** a random look unique to your site (recommended), or
  choose shapes, colours and your own background picture
- **user accounts:** sign in with a password, a key (OpenPGP or SSH), both,
  or either; usernames chosen, suggested, or assigned at random
- **the onion address:** random, a custom one that starts with a word you
  choose, or a key you already have
- **the offline bundle:** say yes, and give the system and version from
  step 2 (for example `debian:13`). This is what stops the server from
  downloading anything itself.

## 4. Look at it

```sh
python3 wizard.py preview           # then open http://127.0.0.1:8080
```

## 5. Copy everything to the server

```sh
rsync -a --delete --exclude .git --exclude .env --exclude ".env.*" --exclude "*.bak" ./ root@YOUR.SERVER.IP:onionlab/
```

This copies the folder, including `bundle/` and, if you made one,
`identity/` (your address's secret key). After installing, the installer
deletes that key copy from the server's folder; your original stays on your
computer, so keep it backed up offline.

## 6. Install

```sh
ssh root@YOUR.SERVER.IP
cd onionlab && ./install.sh
```

It shows what it will do, asks once, and finishes by printing your address,
for example:

```
http://ason6k2pfypgmc2eie7dcnher77ixbx5q5vivju36cwpn424r2fmgwqd.onion
```

Open that address in Tor Browser. Done.

---

## After that

| you want to… | do this |
|---|---|
| check that everything is fine | `onionlab status` (on the server) |
| change the site or settings | change it on your computer, repeat steps 5–6 (the address stays the same) |
| get a custom address later | `python3 wizard.py vanity mysite`, run the wizard again and pick "existing", then steps 5–6 |
| make the site private | `onionlab client-auth add --name alice` (gives Alice her key) |
| back up the address | `onionlab identity export /root/backup`, then keep it offline |
| remove everything | `onionlab uninstall` (keeps the address unless you add `--purge`) |

Updates install themselves every day, through Tor.

## If the installer stops

It stops rather than do something unsafe. Each message says what to do. The
common ones:

| message says | do this |
|---|---|
| no administrator has an authorized SSH key | step 2: set up key login first |
| no offline package bundle | run the wizard's bundle step, then step 5 again |
| the bundle is for another system | rebuild it with the server's system and version (step 2) |
| bundle signature does not match | sign it with the SSH key you use to log in (the wizard uses `~/.ssh/id_ed25519` by default) |
| the distribution's own tor is running | add `--stop-system-tor` (it is restored when you uninstall) |
| this system cannot give the full protection | usually a container-type VPS: better to use a real VM; or add `--allow-weaker` |

Next steps (customizing, your own address, replacing the demo with your
site, day-to-day use): [GUIDE.md](GUIDE.md). Security design: [AUDIT.md](AUDIT.md).
