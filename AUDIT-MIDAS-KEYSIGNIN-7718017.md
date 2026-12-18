# Midas audit — 7718017 key sign-in/captcha markup
105 tests pass executed; real ssh-keygen -Y + GnuPG clearsign verified, wrong namespace/tamper rejected. Pure-Python Ed25519/RSA, exact PKCS1, s<L, RSA 2048-8192.
1 MEDIUM-HIGH VERIFIED appended PGP private key stored verbatim DB keys.py:170-180,429 sqlite.py:136-162 reproduced. Reject PRIVATE anywhere, store re-armored public only.
2 MEDIUM small-order Ed25519 A/R accepted, identity key forgeable reproduced keys.py:71-383. Reject small-order.
3 MEDIUM challenge no site identity, PGP cross-site relay within TTL site.py:227-233. Include onion/per-install ID.
4 MEDIUM unauth DoS ~1000 subkeys verify seconds, throttle race, register challenges plaintext password+64KB x20k ~1.3GB. Cap subkeys/semaphore/bytes/hash early.
5 LOW enumeration timing, no key lifecycle/revoked-expired, same key unlimited accounts.
6 LOW assigned-name bearer/rerollable.
Clean: 144-bit code 600s single-use, purpose separation, both binds, throttle/generic, fresh session, SSH namespace/fingerprint, PGP packet checks, captcha markup no XSS.
Delta2 unchanged: admin_public_keys user_conf high, HSDir event[4], failover unguard, key rmtree.
