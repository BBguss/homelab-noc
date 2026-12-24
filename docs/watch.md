# Watching the hub from outside

If the hub's machine dies, the hub cannot say so. Two independent ways to be told; use one
or both.

## `noc watch` on another machine

Any Linux, Synology (DSM 7) or macOS machine that reaches the hub. It asks
`GET <hub>/healthz` (no sign-in; answers `ok`, or `stalled` when alerts are no longer being
evaluated). The watcher's address must be inside the hub's `--allow` list.

It alerts after 3 failed checks in a row spanning at least 2 minutes, sends once when the hub
goes down and once when it is back (with the duration). When a check fails it first tries its
own internet connection; if that is gone too, nothing is counted against the hub.

`/etc/noc/watch.json`, mode `0600` (a world-accessible file is refused):

```json
{
  "lang": "en",
  "interval_secs": 30,
  "internet": ["1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"],
  "hubs": [{ "name": "forge", "url": "http://192.0.2.10:5195" }],
  "channels": [
    { "type": "telegram", "name": "phone", "bot_token": "123456:replace", "chat_id": "123456" },
    { "type": "ntfy", "server": "https://ntfy.sh", "topic": "replace-with-a-long-random-name" }
  ]
}
```

Channel types and fields are those of the dashboard's notification settings: `telegram`,
`discord` (`webhook_url`), `ntfy` (`server`, `topic`, `token`), `webhook` (`url`, `bearer`),
`smtp` (`host`, `port`, `security`, `username`, `password`, `from`, `to`).
`"internet": []` turns the own-connection check off (a LAN-only watcher).

Check it, then install the service:

```sh
sudo noc watch --test
# Linux, Synology
sudo cp deploy/noc-watch.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now noc-watch
# macOS
sudo cp deploy/com.noc.watch.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.noc.watch.plist
```

The watcher keeps no state: restarted during an outage, it reports that outage again.

## Heartbeat to a dead-man's-switch service

`noc hub --heartbeat-url https://…` calls the URL every minute while the hub is healthy
(nothing is sent when its evaluation loop is stuck). Set the service to alert when calls stop
for a few minutes. The URL usually contains a secret; it is never written to the log, but it
is visible in the process list and the unit file, so keep the latter readable by root only.
