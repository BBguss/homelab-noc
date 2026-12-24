The agent runtime: periodic collectors (proc, network, TCP, commands), the journald follower with classification and folding, a bounded outbox, and the sender that posts to the hub. A failing collector keeps its last value, and journalctl exiting or missing is retried every 10 seconds. Entry point is run_agent(). `actions/` is the opt-in host-action loop (long-poll the hub, re-plan, snapshot, apply, verify, roll back); see "Host actions" in docs/architecture.md.

## Backup health and certificate expiry

Two optional inventory collectors, silent (state "absent") until configured. Both only read metadata, never file contents.

- `--backup name=/path/glob[,max-age=26h]` (repeatable) and/or `/etc/noc/backups.conf` (same syntax, one target per line, `#` comments; re-read every minute, a missing file means none). The last success is the newest mtime among the paths the glob matches; `*` and `?` work within one path segment and nothing is walked below the glob. `max-age` takes `s`, `m`, `h` or `d` (default 26h). Hub alert `backup-<name>`: warn past max-age, crit past twice that or when nothing matches, cleared when fresh.
- `--cert host:port` (repeatable) does a TLS handshake with SNI and reads the leaf certificate without verifying the chain, so self-signed and private-CA certificates report too. `--cert-file /path.pem` reads the first certificate in a PEM file. Checked every 5 minutes. Hub alert `cert-<target>`: warn under 21 days, crit under 7 days or when expired. An unreadable target is shown on the Backups page but does not alert (use `--reach` for that).

Results travel in `Inventory.backups` and `Inventory.certs` (both optional, so older agents and hubs stay compatible) and appear on the Backups page.
