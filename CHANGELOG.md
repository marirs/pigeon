# Changelog

What changed in each version, for the people who run Pigeon. [VERSIONING.md](docs/VERSIONING.md) says what a version number promises.

## 0.1.0 (not released)

The first version. Pigeon receives mail for your domains and forwards it to mailboxes you have elsewhere, and sends mail as those domains for applications you allow.

### Forwarding

- Aliases, wildcard aliases, reject rules, several destinations per alias, a default destination per domain, a catch-all and plus-addressing
- SRS return paths, including for senders whose address is too long to encode
- SPF, DKIM, DMARC and ARC checked on arrival and recorded in `Authentication-Results`; an ARC seal added on the way out
- Mail that fails its sender's `p=reject` DMARC policy refused with a 550
- A durable queue: mail is on disk before it is acknowledged, retried for five days, and reported to its sender when it cannot be delivered
- Blocklists, greylisting and an external spam scanner, all off until configured

### Sending

- Submission on port 587 with STARTTLS, a credential for each application, and grants that say which addresses it may write as
- DKIM signing, an hourly limit on recipients, and delivery directly or through a relay whose certificate is verified

### Running it

- The `pigeon` command for all configuration, with `--json` output and `--dry-run`
- DNS checks that print the record to publish, start a new domain once its MX record points here, and stop one whose record moves away
- Email alerts, a health check, Prometheus metrics, backup and verify
- CSV import and export, which also keep a second node in step
- A systemd unit, a Dockerfile, a sample configuration and a certbot hook

### Known limits

- No run against Gmail, Outlook, Yahoo, Fastmail or Proton is on record. Keep your previous provider as a second MX until you have seen your own mail arrive.
- Forwarding needs outbound port 25. A relay carries only the mail your applications send.
- Mail from a mailing list that changes messages is refused when its author's domain publishes `p=reject` and the list leaves the author's address in `From:`.
- One domain's DKIM key cannot be replaced without removing the domain and adding it again.
- The [roadmap](docs/ROADMAP.md#not-built) lists what else is missing, and the [threat model](docs/THREAT-MODEL.md) what is not defended against.
