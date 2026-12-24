# Security

What Pigeon does to protect mail, keys and credentials. The [threat model](THREAT-MODEL.md) says who it defends against and what it does not cover.

## Not an open relay

Port 25 accepts a message only for a domain that is active here, and only for an address that domain's rules accept. Anything else is refused while the sender is connected.

Port 587 sends to any address, and only for an application that has logged in over TLS and been granted the address it writes as.

Both are covered by `crates/pigeon-smtp/tests/relay.rs`: local and remote recipients, with and without a login, with and without a grant.

## Encryption in transit

- Port 25 offers STARTTLS when a certificate is configured, and accepts mail without it, as mail servers have to.
- Port 587 accepts no login before STARTTLS. That cannot be turned off.
- Delivery uses TLS whenever the other server offers it. If the handshake then fails, the message waits. It is not sent in the clear.
- A relay's certificate is verified before Pigeon logs in. The certificate of a recipient's mail server is not, because few have one that could be.
- TLS is rustls. No build contains OpenSSL.

## Passwords and keys

Application passwords are random, shown once, and stored as Argon2id hashes. A wrong password and an unknown user take the same time.

Relay passwords and DKIM and SRS keys are files, outside the database, in directories only Pigeon's user can read. The daemon does not start when the permissions are wider: 0700 for a directory and 0600 for a file. No command prints a private key, and none is logged.

A backup of the database holds no key. A backup of the `keys` directory does, and needs the same protection.

## Limits

| What | Limit |
|---|---|
| connections at once, on each port | 256, and 20 from one address |
| commands in one connection | 2000 |
| recipients of one message | 100 |
| size of one message | 50 MB |
| message bodies held in memory | 125 MB for both ports together; past that, large messages get `452` |
| logins in one connection | 3 |
| recipients an application may send to | 500 an hour, 50 at once |
| free disk | below 256 MB, mail gets `452` |

Only the sending limit can be configured, as `messages_per_hour` and `burst`. Refused recipients count against a budget, which slows down guessing addresses.

## Files and privileges

Spool files are named by Pigeon and never from an address. SQL is always parameterised, and foreign keys are on.

The daemon binds its ports and then runs as an ordinary user. The systemd unit starts it as that user with one capability, for low ports, and with a read-only view of the system.

## DNS

Answers are untrusted input, and an answer that does not come is not a verdict. A domain stops accepting mail when its MX record is seen to point elsewhere, not when the lookup fails.

## Logs

Logs hold addresses, message ids and what other servers said. They hold no passwords, keys or message text.

## Checks on every change

CI runs the tests, `cargo deny` for advisories, licences and banned crates, and checks that no TLS library but rustls is linked. The SMTP parsers, the MIME parser and the DNS handling have fuzz targets in `fuzz/`.

---

## Reporting a vulnerability

Email **sg@nirvana.me** with `pigeon security` in the subject. Please include
what you did, what happened, and what you expected — a reproduction is worth
more than a classification.

**Please do not open a public issue for anything that lets somebody read mail,
send as somebody else, or take over the host.** An open relay or a signing-key
disclosure is exploitable by anyone reading the tracker within hours of it
appearing there.

What to expect:

- **Acknowledgement within 72 hours.** This is one person's project, not a
  vendor with a rota; if you have not heard back in a week, send it again.
- **An assessment, in the open, of what it means.** Including "this is a
  problem and here is why it is not being fixed yet", which is sometimes the
  answer for a project at this stage.
- **A fix and a release** for anything in the "defended" column of
  [THREAT-MODEL.md](THREAT-MODEL.md), which is the list this project claims to
  hold.
- **Credit in the release notes** unless you would rather not have it.

Anything in the "not defended" section of the threat model is documented rather
than fixed. Reports about those are still welcome — the useful outcome is
usually that the documentation was wrong about the *scope* of the gap — but
they will not be treated as vulnerabilities.

### Scope

In scope: the daemon, the CLI, the packaged systemd unit and Dockerfile, and
anything that reaches them from the network.

Out of scope: findings that require an attacker who already has the machine or
the database file, denial of service through raw volume against a single host
with no rate-limit bypass, and reports about the deliberate decisions listed in
the threat model.

### No bounty

There is no money. There is a fast reply, a fix, and credit.
