# Pigeon

**Self-hosted email forwarding for your domains.**

Pigeon receives mail for the domains you own and forwards it to the mailboxes you already use. It also sends mail as those domains, over authenticated SMTP submission, for the applications you allow.

It is a daemon, a command-line tool and one SQLite database, on your server and with your DNS. There is no dashboard, no hosted service and no telemetry.

---

## What it does

Forwarding:

- Any number of domains, aliases and wildcard aliases on one host, with several destinations per alias
- A default destination per domain, an optional catch-all, and rules that refuse an address
- Plus-addressing: `hello+tag@` is routed as `hello@`
- Return paths rewritten with SRS, so SPF is judged on this server's name and bounces find their way back to the original sender
- The sender's DKIM signature left intact, and an ARC seal added
- A queue on disk with retries for five days, and a report to the sender when delivery fails

Sending:

- Submission on port 587 with STARTTLS required
- One credential per application, limited to the addresses you grant it and to an hourly rate
- DKIM signing with the domain's own key
- Delivery straight to the recipient's mail server, or through a relay you name

Operating:

- Everything is managed with the `pigeon` command, with `--json` output for scripts
- MX, SPF, DKIM, DMARC and reverse DNS checks that print the record to publish
- An email when a domain stops working and when it recovers
- Mail that fails its sender's `p=reject` DMARC policy is refused
- Blocklists, greylisting and an external spam scanner, all off until configured
- A health check with an exit code, Prometheus metrics, and backup and verify commands

Pigeon has no mailboxes, IMAP, webmail or user accounts, and does not filter spam itself.

---

## Requirements

- A Linux server, x86-64 or arm64, with a static public address
- TCP port 25 open in both directions. Many cloud providers block outbound port 25 until you ask
- Reverse DNS for the address, pointing at the server's hostname
- Control of the DNS for your domains
- A mailbox somewhere else to forward to

A recycled address may already be on a blocklist. Check it before building on it.

---

## Install

These steps take a new Debian or Ubuntu server to forwarding mail. Replace `mx.example.com` with the server's name, `example.com` with your domain and `you@your-mailbox.example` with your mailbox.

### 1. Build and install

With [Rust](https://rustup.rs) 1.89 or later:

```bash
sudo apt-get install -y build-essential ca-certificates git
git clone https://github.com/marirs/pigeon
cd pigeon
cargo build --release --locked

sudo install -m0755 target/release/pigeond target/release/pigeon /usr/local/bin/
sudo useradd --system --home-dir /var/lib/pigeon --shell /usr/sbin/nologin pigeon
sudo install -d -m0700 -o pigeon -g pigeon /var/lib/pigeon
sudo install -d -m0700 -o pigeon -g pigeon /var/lib/pigeon/keys
sudo install -d -m0700 -o pigeon -g pigeon /var/lib/pigeon/secrets
sudo install -d -m0700 -o pigeon -g pigeon /var/lib/pigeon/spool
```

### 2. Configure

```bash
sudo install -d -m0755 /etc/pigeon
sudo install -m0644 packaging/pigeon.toml /etc/pigeon/pigeon.toml
sudo nano /etc/pigeon/pigeon.toml
```

Set `hostname` to the server's name. The rest works as it is.

Create the key that signs return paths:

```bash
sudo -u pigeon pigeon srs init
```

### 3. Start

```bash
sudo install -m0644 packaging/pigeond.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pigeond
sudo -u pigeon pigeon health
```

If it does not start, `journalctl -u pigeond -n 20` says why.

### 4. Add a domain

```bash
sudo -u pigeon pigeon domain add example.com --to you@your-mailbox.example
sudo -u pigeon pigeon alias add example.com hello,support
```

Publish the DKIM record it prints, and these three:

```text
example.com.         MX    10 mx.example.com.
example.com.         TXT   "v=spf1 mx ~all"
_dmarc.example.com.  TXT   "v=DMARC1; p=none"
```

Then check them:

```bash
sudo -u pigeon pigeon domain check example.com
```

It lists what is missing and the record to publish. The domain starts accepting mail once its MX record points at this server: at that check, or by itself within 15 minutes.

### 5. Send yourself a message

From an account elsewhere, write to `hello@example.com`. Then:

```bash
sudo -u pigeon pigeon queue list
journalctl -u pigeond -n 50
```

An empty queue means the message has left.

### Next

[DEPLOY.md](docs/DEPLOY.md) covers certificates, alerts, sending from your own applications, relays and Docker. [ACCEPTANCE.md](docs/ACCEPTANCE.md) is the procedure for proving that Gmail, Outlook and others accept what your server sends.

---

## Using it

Every level of the command has help, and a noun on its own prints it: `pigeon`, `pigeon domain`, `pigeon domain add --help`. The full reference is [CLI.md](docs/CLI.md). The commands below run as the `pigeon` user, as above.

### Aliases

An alias without a destination uses the domain's default, so the address you forward to is typed once:

```bash
pigeon alias add example.com hello,hi,support
pigeon alias add example.com billing --to finance@your-mailbox.example
pigeon alias add example.com security --to a@one.example,b@two.example
pigeon alias add example.com 'shop-*'
pigeon alias add example.com old-address --reject
pigeon alias list example.com
```

The most specific rule wins: an exact alias, then the wildcard with the most literal characters, then the catch-all. Anything else is refused while the sender is still connected.

### Catch-all

```bash
pigeon catchall add example.com
pigeon catchall remove example.com
```

With a catch-all, every address on the domain is accepted, so spam to guessed addresses is accepted too. It suits a domain where any address should work.

### Moving a mailbox

```bash
pigeon destination list
pigeon destination replace old@previous.example you@your-mailbox.example
```

This changes every alias, catch-all and default that used the old address, on every domain. Add `--dry-run` to try it first.

### Tracing an address

```bash
pigeon route inbound hello@example.com
```

It shows the rule that matches and where the mail goes, without sending anything.

### Sending

An alias gives no permission to send. Turn sending on for the domain, create a credential for each application and grant it addresses:

```bash
pigeon domain outbound example.com on
pigeon auth add laptop
pigeon auth allow laptop hello@example.com
```

`auth add` prints a username and a password, once. Any mail client can use them on port 587 with STARTTLS. The listener is off until it is configured: see [DEPLOY.md](docs/DEPLOY.md#sending-from-your-own-applications).

---

## Backup and upgrade

```bash
sudo -u pigeon pigeon backup /var/lib/pigeon/backup.db
```

Copy that file off the server together with `/var/lib/pigeon/keys` and `/var/lib/pigeon/srs.key`, then delete it: the command never overwrites a file. **The DKIM keys are not in the database.** Without them every domain needs a new key and a new DNS record.

To upgrade, build the new version, then:

```bash
sudo systemctl stop pigeond
sudo install -m0755 target/release/pigeond target/release/pigeon /usr/local/bin/
sudo systemctl start pigeond
```

The daemon copies the database before it migrates it. An older version refuses a newer database, so going back means restoring that copy. See [OPERATIONS.md](docs/OPERATIONS.md) and [RECOVERY.md](docs/RECOVERY.md).

---

## When something is wrong

A problem on the server itself, such as an unreadable key or a port that is taken, stops the daemon at startup with the reason. A problem with one domain's MX record stops only that domain, and the others keep working. A resolver that does not answer stops nothing.

When a domain stops, Pigeon emails you what broke and what to publish, once alerts are configured. Run `pigeon alerts test` after setting them up: a broken alert path is silent, which looks like everything working. See [ALERTING.md](docs/ALERTING.md).

---

## Status

Pigeon is before 1.0. Configuration, commands and JSON output can change between minor versions, and the release notes say so when they do. Database upgrades are supported from the first release on.

The test suite covers the protocol, the queue and the crash paths. There is no recorded run against Gmail, Outlook, Yahoo, Fastmail or Proton. Keep your previous provider as a second MX until you have seen your own mail arrive.

---

## Documentation

- [Deploying](docs/DEPLOY.md), [operating](docs/OPERATIONS.md) and [recovering](docs/RECOVERY.md)
- [CLI reference](docs/CLI.md)
- [Sending](docs/OUTBOUND.md) and [alerting](docs/ALERTING.md)
- [Security](docs/SECURITY.md) and the [threat model](docs/THREAT-MODEL.md)
- [Architecture](docs/ARCHITECTURE.md), [running two nodes](docs/CLUSTER.md) and [dependencies](docs/DEPENDENCIES.md)
- [Versioning](docs/VERSIONING.md), the [changelog](CHANGELOG.md) and the [roadmap](docs/ROADMAP.md)

The design notes for each milestone are in `docs/M*-*.md`.

---

## Contributing

Bug reports, documentation fixes and pull requests are welcome, under the project's licence. Report anything that could let somebody read mail, send as somebody else or take over a host by email, as [SECURITY.md](docs/SECURITY.md#reporting-a-vulnerability) describes, and not in a public issue.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
