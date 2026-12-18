# Midas delta3 verification — e905e01
110 tests pass executed.
Zero-high for realistic configs: per-user signer user_conf Match headline fixed host.py:392-475, shell SSH_CONNECTION/root home/PubkeyAuthentication.
Correction: HSDir event[4] was hsdir (format HS_DESC action address auth hsdir); my descriptor-id claim wrong. Real per-HSDir counting fixed torctl.py:258-309.
Partial residuals: Python AllowUsers !admin * negation reproduced host.py:319-328; user_conf fallback global; sshd absent Python trusts keys shell dies; Match Host localhost.
Failover in-process fixed; _STUCK module global next process re-guards before stop old unit torclient.py:108-158.
Key containment headline fixed; repo-wide not identity-only identity=site rmtree, identity_removed recorded before delete, TOCTOU, --identity undeleted by design.
Key-signin findings untouched (predates): private-key storage etc in AUDIT-MIDAS-KEYSIGNIN-7718017.md.
Punch: negation, sshd-absent fail-closed Python, persist stuck/stop-before-reguard, identity_removed after verified delete + identity/ containment.
