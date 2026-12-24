# Agent updates from the dashboard

Off by default. A host accepts an update only when its owner turned it on there and the build
is signed with a release key pinned on that host. The hub cannot change either.

## Once

1. Make the key on your own computer, not on the hub: `noc keygen --out noc-release`.
   Keep `noc-release` offline; `noc-release.pub` holds the public key (`nocpk1_…`).
2. Bring each agent to a build that knows updates, and pin the key. Run on the host, with the
   public key from your own copy:

   ```sh
   curl -fsSL <hub>/install.sh | sudo sh -s -- --update-key nocpk1_…
   ```

   Update the hub first: this installs the build that the hub offers. The script writes the
   service unit again, so flags you added to its `ExecStart` by hand are lost; keep them in a
   drop-in. It keeps the name and token, writes `/etc/noc/update.pub` and adds the line `update` to
   `/etc/noc/actions.allow`. **Do not add that line by hand while an agent from before
   December 2026 is installed: such an agent does not know the word and stops at its next start.**

## Every release

1. Build from a clean commit and name the files `noc-<os>-<arch>` (`linux-amd64`,
   `linux-arm64`, `darwin-arm64`, `darwin-amd64`).
2. `noc sign --key noc-release noc-linux-amd64 …`, then `noc verify --key noc-release.pub …`.
3. Copy the files **and** their `.sig` files to the hub's download folder (`<data>/dl`).
4. Access & agents > Agent versions > Update, one host at a time.

## What happens on the host

The agent checks signature, platform, build date (newer only), size and hash. The new build then
runs on trial for at most 45 s; the installed one is replaced only after the hub accepted a
report from it. A build that crashes, hangs or loses the hub is undone by the host itself. What
was logged meanwhile is read afterwards (Linux; on macOS the log lines of those seconds are
missed).

By hand: `sudo noc update-rollback`, then restart the agent.

## Limits

- Windows: run `install.ps1` again; the agent cannot replace itself there.
- The hub's own machine: hub and agent share one program and are updated together.
- Signatures do not expire. To withdraw a release that is already public, remove its key from the
  hosts and pin a new one.
- Over plain HTTP somebody on the path can start an update to a newer build that you signed,
  but not to anything else.
