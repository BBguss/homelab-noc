# UPS monitoring

The agent has a `ups` collector. It reads NUT (`upsc`) or apcupsd (`apcaccess`) every 30 s and
reports battery %, runtime, load, input voltage and status (`OL` on mains, `OB` on battery,
`LB` low battery, `RB` replace battery). If neither tool is installed the collector shows
`absent` on the Access page and nothing else happens. That is the normal state of a host
without a UPS.

Alerts (per UPS, `<name>` is the NUT name or apcupsd `UPSNAME`):

| Alert | Level |
|---|---|
| `ups-onbattery-<name>` | warn on battery; crit when `LB` or runtime under 5 min |
| `ups-battery-low-<name>` | crit on `LB`; warn under 20 % charge or when the UPS asks for a new battery (`RB`) |

The host page shows a "Power (UPS)" line at the end of the Hardware section.

## Ubuntu / Debian (USB UPS)

```sh
sudo apt install nut nut-client
sudo nut-scanner -U            # prints a ready-made [ups] block; or write it by hand:
```

`/etc/nut/ups.conf`:

```ini
[ups]
    driver = usbhid-ups
    port = auto
```

`/etc/nut/nut.conf`: `MODE=standalone`. Then:

```sh
sudo systemctl restart nut-driver-enumerator nut-server nut-monitor
upsc -l                        # lists "ups"
upsc ups                       # should show ups.status, battery.charge, ...
```

The agent runs `upsc` as its own user. NUT's default `upsd` accepts local queries without a
login, so no extra setup is needed. If `upsc` works for you but the Access page shows
`denied`, check that `upsd` listens on `127.0.0.1` (`/etc/nut/upsd.conf`: `LISTEN 127.0.0.1 3493`).

apcupsd works as well (APC only): `sudo apt install apcupsd`, set `DEVICE` empty and
`UPSCABLE usb` in `/etc/apcupsd/apcupsd.conf`, enable it in `/etc/default/apcupsd`
(`ISCONFIGURED=yes`), restart, then check `apcaccess status`.

## Synology (DSM)

1. Connect the UPS by USB. In Control Panel > Hardware & Power > UPS, enable "Enable UPS
   support", pick "USB UPS", and tick "Enable UPS Network Server".
2. Under "Permitted DiskStation devices" add the IP of the host that runs the agent (use
   `127.0.0.1`/the NAS itself if the agent runs on the NAS).
3. DSM ships `upsc` (`/usr/bin/upsc`). Check from SSH: `upsc ups@localhost`. The DSM UPS name
   is `ups`.
4. The collector lists devices with `upsc -l` (local server). If your NAS agent cannot see
   `ups` there, install the agent on the NAS itself, or run NUT on a Linux host as above and
   point the Synology at it as a "Synology UPS server".

## Check

After the tool works, the agent picks it up within a minute: the Access page lists `ups` as
`ok`, and `GET /api/snapshot` has `inv.ups` for the host.
