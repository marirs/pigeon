# Alerting

Pigeon emails you when a domain stops working. This page covers what it reports, how to keep the alerts themselves working, and where they cannot be relied on.

## Configuration

```toml
[alerts]
enabled  = true
identity = "pigeon@ops.example.net"
to       = "me@your-mailbox.example"

confirm_checks    = 3      # failures in a row before a domain counts as failing
cooldown          = "6h"   # least time between alerts about one domain
breaker_threshold = 0.5    # share of domains failing at once that points at the resolver
```

Alerts are off until `enabled` is true. Restart the daemon after changing them. All alerts go to `to`.

## What is reported

The daemon checks every domain's DNS every 15 minutes.

| Alert | When |
|---|---|
| A domain has stopped accepting mail | its MX check fails `confirm_checks` times in a row |
| A domain is accepting mail again | a domain that was reported passes |
| DNS checks are failing across domains | the share of failing domains reaches `breaker_threshold` |
| The TLS certificate is expiring | once a day, from 14 days before expiry |

A domain is stopped at the first failed check, and reported after the third: the alert waits so that one bad answer is not a message. A resolver that does not answer is not a failed check.

The message quotes what `pigeon domain check` found, with the record to publish.

A growing queue and a full disk are not alerted. `pigeon health` exits with 3 when mail has waited more than a day, and the [metrics](OPERATIONS.md#metrics) have the queue and the free space.

## The identity must not be on a domain Pigeon carries

An alert about `example.com` sent as `alerts@example.com` is lost to the fault it reports: with the DKIM record gone and a policy of `p=reject`, the receiver discards it. The daemon refuses to start with such an identity.

Use an address on a domain hosted elsewhere, and add this server to that domain's SPF record.

## Keeping the noise down

- **Changes, not states.** A domain that is still failing is not reported again within the cooldown.
- **Confirmation.** One failed check reports nothing.
- **The resolver.** When many domains fail in one cycle the fault is most likely the resolver. One message says so, in place of one per domain.
- **Recovery.** You are told when a reported domain works again, so a fixed domain and a forgotten one look different.

## Testing

```bash
pigeon alerts test
```

This sends one message down the same path the daemon uses, straight to the mail server for `to`, and exits with 3 when it is refused. Run it after setup and now and then from cron: when alerting breaks, the symptom is silence.

## What email cannot tell you

These alerts depend on the thing they watch. If outbound port 25 is blocked, or this server lands on a blocklist, they stop arriving.

`pigeon health` and `pigeon domains check` are what to trust. If you depend on this server, run them from a monitor that does not use its mail:

```bash
pigeon health --json
pigeon domains check --json
```
