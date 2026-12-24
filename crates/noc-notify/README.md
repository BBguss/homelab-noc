Alert notifications for the hub: a pure send policy (crit now, warn after a delay, cleared only
after a sent raise, quiet hours, daily summary, dedupe, per-channel rate limit), channel senders
(Telegram, Discord, ntfy, SMTP, webhook), the encrypted config store (`notify.json` + `notify.key`),
the capped send log (`notify-log.jsonl`) and the persisted policy state (`notify-state.json`).

Acknowledged alerts (ack / snooze / mute, `alert-acks.json` on the hub) send nothing: the hub
marks every transition of an alert acked at that moment with `fields.acked` and `Notifier::feed`
drops it (raise, escalation, clear alike), and the active list given to the 30 s tick leaves acked
alerts out, so a held warn acked before its delay is dropped and the daily summary lists only
unhandled alerts. An escalation or sig change lifts a plain ack first, so that transition is sent.

Transitions marked `fields.maintenance` (the host is in maintenance) are dropped the same way,
except a clear: channels that were told about the alert hear that it is over. In the active list
alerts of such hosts, and snoozed ones, are `held`: a pending message waits for them.

The daily summary carries a report of the last 24 h when `Notifier::run` is given a `ReportFn`
(called on the blocking pool, only when a summary is due): what needs action ("Nothing needs
action." when nothing does), what broke and how it ended, what recovered from earlier, and the hosts
where nothing happened; at most 10 lines per list. Without a report it lists the active alerts.
