# Alert codes

The domain sets a stable code and parameters; the UI and notifications translate them. Texts exist in
`web/i18n/en.json` and `id.json`.

## Alert codes and params (domain sets them, UI/notify translate `al.<code>.title|detail`)
Params are strings; numbers are plain (`86`, not `86 °C`), times unix ms, sizes bytes.

| code | id key | params |
|---|---|---|
| `host.down` | `stale` | `last_seen` |
| `hub.link` (one alert on the hub's host for a shared outage) | `outage` | `hosts` (comma list, everyone affected), `n`, `total`, `last_seen` (list, same order), `missing` (still down) |
| `disk.full` | `disk` | `pct`, `limit` |
| `mem.high` / `mem.locked` | `mem` / `mlock` | `pct`, `limit`, `top` / `bytes`, `pct` |
| `mem.pressure` / `mem.oom` | `mempressure` / `oom` | `detail` |
| `load.high` | `load` | `load`, `cores`, `limit` |
| `wifi.weak` | `wifi` | `iface`, `dbm`, `limit` |
| `route.none` | `route` | |
| `units.failed` | `units` | `n`, `units` |
| `pm2.nopid`, `pm2.stopped`, `pm2.waiting`, `pm2.down` | `pm2-*` | `name`, `status`, `restarts` |
| `ssh.brute` | `sshfail-*` | `ip`, `n` |
| `web.repeat` | `webaccess-*` | `user`, `ip`, `n` |
| `service.flap` | `flap-*` | `name`, `n` |
| `gpu.temp` / `gpu.vram` | `gpuN-*` | `gpu`, `temp`, `limit` / `gpu`, `free`, `total` |
| `gpu.lost` | `gpulost-<pci address>` | `bus`, `name` |
| `temp.cpu`, `temp.disk` | `temp-*` | `name`, `temp`, `warn`, `crit` |
| `reach.internet`, `reach.gateway`, `reach.dns`, `reach.host` | `reach-*` | `target`, `failed`, `tried`, `err` |
| `ctr.stopped`, `ctr.unhealthy`, `ctr.restarting`, `ctr.oom` | `ctr-*` | `name`, `status`, `exit` |
| `fw.off`, `port.exposed` | `fw`, `exposed` | `n`, `ports` |
| `smart.failed`, `smart.sectors`, `smart.wear`, `smart.trend` | `smart-*` | `dev`, `model`, `n`, `detail` |
| `updates.security`, `reboot.required` | `updates`, `reboot` | `security`, `pending` / `pkgs` |
| `zpool.bad`, `raid.degraded`, `mount.full`, `capacity.soon` | existing | `name`, `state` / `path`, `pct` / `path`, `days` |
| `raid.none` (notice, standing risk: RAID0 or a single-disk data volume on a NAS) | `raidrisk-*` | `name`, `level`, `disks` |
| `backup.stale`, `backup.missing`, `cert.expiring` | existing | `name`, `age` / `target`, `days` |
| `ups.battery` | existing | `name`, `pct` |
| `vm.stopped` (onboot guest not running), `vm.backup` (failed or >7 days old while a job covers it) | `vm-<id>`, `vmbackup-<id>` | `id`, `name`, `status` / `age`, `err` |
| `vm.neverbackup` (a job covers it, no backup exists: notice, warn after 8 days) | `vmbackup-<id>` | `id`, `name` |
| `vm.nobackup` (notice: onboot guests with no backup and no job) | `vmnobackup` | `n`, `names` |
| `syno.volume`, `syno.package`, `syno.backup` | `syno-*` | `name`, `status` / `result`, `err` |
| `agent.old` (notice) | `agentold` | `build`, `hub_build` |

Any extra param is fine; a missing translation falls back to `title`/`detail`.

## When an alert is raised
- Temperature warn: above the limit for 2 min; crit at once. Clear: below limit-3 for 1 min.
- Load: above the limit for 3 min.
- GPU not responding: 2 min.
- Reach: most `paths` fail on 3 runs in a row (agent decides `ok`); dns likewise.
- Host: `late` after 15 s (UI only, no alert), `down` + alert after 75 s.
- Shared outage: 2 or more hosts, and at least half of the known remote hosts, go down within
  45 s: one `outage` alert, no per-host `stale` unless a host is still down 3 min after the
  others are back.
- Hub start: no `stale` for the first 90 s after start.
- Repeats: an alert id that cleared and comes back 3+ times in 60 min stays raised as
  "recurring" (`params.recur` = times in 24 h) and clears after 30 quiet minutes. Notifications
  go out once per recurring episode, and again when it is back for good: a crit round at once, at
  most one message per alert in 30 min (if it still holds when those end, then); a warn round
  after 5 min, at most once an hour.
- On and off: a condition that never holds long enough by itself is raised when it held for 65%
  of the last 10 min (or twice its waiting time), and clears below 50%.
- Maintenance: no raise, no notification except the clear of an alert that was notified; conditions are logged with `fields.maintenance=1`;
  what still holds at the end is raised then.
The pending state (`since when over the limit`) lives in a tracker struct owned by the hub.

## HTTP API (session as the other GETs; POST needs the CSRF header + admin, like `alertack.rs`)
- `GET /api/maintenance` -> `[Maintenance]`; `POST /api/maintenance` `{host, minutes (5..10080),
  reason}` -> `Maintenance`; `POST /api/maintenance/end` `{host}` -> `{ok:true}`. Stored in
  `<data>/maintenance.json`. Logged as events `maint.started`/`maint.ended`. Errors: 400
  `BAD_REQUEST`, `BAD_HOST`, `BAD_MINUTES`, `BAD_REASON`; 404 `UNKNOWN_HOST`, `NOT_IN_MAINTENANCE`;
  413 `TOO_LARGE`.
- `GET /api/noise?days=7` -> `{days, alerts:[{id,host,code,title,raised,shortLived,medianMs,
  maxMs,acked,lastTs,score,advice}]}`. More than 14 days gives 14 (`days` says so); 400 `BAD_DAYS`.
  - `shortLived` = cleared within 2 min; `medianMs` and `maxMs` are `null` when it never cleared.
  - `acked` is a count; `lastTs` = start of the newest occurrence, valid as `ts` for the incident.
  - `score` 0..100; `advice` is a code: `flapping`, `short`, `never_acked`, `ok`. Sorted by score.
  - From day files, cached 5 min.
- `GET /api/report?day=YYYY-MM-DD` (default today, in the hub's zone) -> `{day,
  hosts:[{host,downMs,raised,cleared}], broke:[item], recovered:[item], action:[item],
  quiet:[host...]}`. 400 `BAD_DAY`; 404 `NO_DATA` when the hub has no events of that day.
  - item = `{id,host,code,params,title,detail,sev,ts,times}`: one per alert id, `times` = how often.
    `ts` = first raise (`broke`), last clear (`recovered`), active since (`action`).
  - `recovered` adds `activeMs`, the total over all repeats. `action` adds `since` (same as `ts`):
    active now, warn or worse, not acknowledged, not in maintenance, worst first.
- `GET /api/incident?id=<alert id>&ts=<ms>` -> `{alert, from, to, truncated, items:[{ts, kind:
  "alert"|"event", id, host, sev, code, params, msg}]}`: 10 min before the raise to 5 min after
  the clear, same host first, other hosts' alerts included; at most 300 items (`truncated`).
  - `ts` is any moment the alert was active; without it, the newest occurrence.
  - `alert` = `{id,host,code,params,title,detail,sev,since,cleared?,active,ack?}`.
  - Items of kind `alert` add `alertCode`, `alertParams`, and `maintenance` when it applied; a
    clear has `params.active_ms`.
  - 400 `BAD_ID`, `BAD_TS`; 404 `ALERT_NOT_FOUND`.
- `GET /api/agents` -> `{agents, pending, hosts}`. Build facts of every host the hub knows, also
  those with the shared token, are the rows of `hosts`: `{host, build, built, status:
  "current"|"old"|"unknown", canUpdate, updateReason?:{code,msg,params}, updateTo?}`.
  `updateReason` says why `canUpdate` is false, `updateTo` is the build an update would install.
  `POST /api/agents/update` `{host}` (admin + unlocked like action run) -> `{job}`.
Durations (`medianMs`, `maxMs`, `activeMs`) are how long the condition held: the quiet time in which a
recurring alert stays raised is left out (`fields.true_ms` of its clear). `downMs` runs from each
host's own `last_seen`; a host that comes back early from a shared outage stops counting then.
Errors: `{"error":{"code":"UPPER_SNAKE","message":"..."}}` for new endpoints; 401 `UNAUTHORIZED`
without a session.
