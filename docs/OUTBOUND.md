# Sending mail

Applications send through Pigeon on port 587: a mail client, a phone, a backup script. Turning the listener on is in [DEPLOY.md](DEPLOY.md#sending-from-your-own-applications).

Sending is separate from forwarding. An alias for `billing@example.com` lets nobody write as `billing@example.com`.

## Who may send what

Three things have to agree before a message is accepted:

1. The application has logged in, over TLS, with its own credential.
2. It has been granted the address it writes as.
3. The domain is active and has sending turned on.

```bash
pigeon domain outbound example.com on
pigeon auth add laptop
pigeon auth allow laptop hello@example.com
pigeon auth allow laptop '*@example.com'      # or any address on the domain
```

The grant is checked against the envelope sender, the `From:` header and the `Sender:` header if there is one. A `From:` that is missing, repeated, or holds more than one address is refused. So is one written so that two mail readers could see different addresses.

Recipients can be anywhere. One on a domain this server carries is routed by that domain's aliases.

| Answer | Meaning |
|---|---|
| `535` | wrong username or password, or a disabled credential |
| `550` | the address is not granted, sending is off for the domain, or the headers cannot be checked |
| `451` | over the hourly limit, the domain's DNS has stopped passing, or it has no DKIM key |

The daemon's log names the reason for each refusal.

## Credentials

A credential belongs to an application, not a person, so one can be stopped without touching the others:

```bash
pigeon auth list
pigeon auth disable laptop     # keeps its grants
pigeon auth enable laptop
pigeon auth revoke laptop hello@example.com
pigeon auth remove laptop --yes
```

The password is random, printed once, and stored as an Argon2id hash. A lost password means a new credential. Disabling one also stops connections it already has open from sending.

## Limits

Each application may send to 500 recipients an hour, 50 of them at once:

```toml
[smtp.submission]
messages_per_hour = 500
burst = 50
```

A message to ten people counts as ten. Zero turns the limit off. A message may have 100 recipients at most, and a connection gets three login attempts.

## Signing

Every message is signed with the DKIM key of the domain in its `From:` header, which is what DMARC compares. A domain without a key sends nothing: the message is answered with `451`.

`pigeon domain check` reports whether the published key and SPF record match.

## Delivery

A `250` means Pigeon has stored the message and is responsible for it, not that the recipient has it.

By default it goes straight to the recipient's mail server. A domain can use an upstream relay instead: see [DEPLOY.md](DEPLOY.md#sending-through-a-relay).

A temporary failure is retried for five days, less often as time passes. A permanent one, or five days without success, sends a report to the address the message came from. `pigeon queue list` shows what is waiting and what the other server said.

## Testing

`pigeon send --from hello@example.com --to you@your-mailbox.example` sends one message straight from the command line, to show that mail can leave this server. It is not signed, not queued, and not checked against any grant. To test what an application's mail does, send from the application.
