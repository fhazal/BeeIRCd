## Installing

### What do I need to run BeeIRCd?

Linux on amd64 or arm64, and root. Debian 12 or 13 and Ubuntu 22.04 or 24.04
are tested; other systems with systemd usually work. A 1 CPU, 512 MB VPS holds
about 5,000 people. See [Install](@start/install).

### My system has no systemd. Can I still use it?

Yes. Run it with OpenRC, runit or a plain shell script, see
[Without systemd](@start/without-systemd), or use [Docker](@start/docker).

### Do I need a separate services package like Anope?

No. NickServ, ChanServ, MemoServ, HostServ, BotServ, OperServ and AdminServ
are part of the same program and share one database. Their commands follow
Anope 2.0.

### How do I get a real TLS certificate?

Answer "Let's Encrypt" in the installer, or set `acme = true` in
[`[tls]`](@config/tls). The machine's DNS name has to point at it and port 80
has to reach it while a certificate is asked for. See
[Firewall and certificates](@start/firewall-certs).

## Running it

### How do I change a setting?

Edit `beeircd.conf`, then `beeircd check` and `beeircd rehash`. Opers with
flag `a` can also use AdminServ on IRC, like `/as set max-users 500`, which
writes the change to the file for you. See
[Changing settings](@run/changing-settings).

### Which changes need a restart?

Ports in the file, the server name, network, SID, prefixes, the cloak, the
`[tls]` block and the `[link]` role among others. `beeircd rehash` tells you
which of your changes wait for a restart. Each setting that needs one is
tagged Restart in the [Configure](@config/) pages.

### How do I update?

`sudo beeircd update`. Every release is signed and checked before it is
installed, a backup is made first, and if the new version doesn't answer
within 30 seconds the old one comes back by itself. See [Updates](@run/updates).

### Where are my backups and how do I restore one?

`beeircd backup` makes one now; a daily timer makes one at 04:00 and keeps
the newest 7. See [Backups](@run/backups).

### I forgot the admin's oper password.

Make a new hash with `beeircd mkpasswd`, put it in `admin_password` under
[`[services]`](@config/services), then `beeircd rehash`.

## Networks

### Can BeeIRCd link with UnrealIRCd?

Yes, with UnrealIRCd 6, over TLS locked to the other server's key. See
[Linking servers](@run/linking).

### Which server runs the services on a network?

One server, usually the hub. Every other BeeIRCd sets `enabled = false` in
[`[services]`](@config/services); their people reach the bots over the link.

### I'm moving from Anope. Do my users have to register again? {1.1}

No. `beeircd import-anope` brings accounts with their passwords, channels,
bots and bans from `anope.db`. It shows a report first and backs up before
writing. See [Moving from Anope](@start/moving).

## Getting help

### Where do I ask?

Open an issue on [GitHub](https://github.com/fhazal/BeeIRCd/issues). A fix
for these pages is welcome too: every page has an "Edit this page on GitHub"
link at the bottom.
