# Deploying Pigeon

The [README](../README.md#install) takes a new server to forwarding mail. This page covers the rest: certificates, alerts, sending, relays, Docker, and what usually goes wrong.

Commands run as the `pigeon` user, for example `sudo -u pigeon pigeon health`. They read `/etc/pigeon/pigeon.toml` unless `--config` or `PIGEON_CONFIG` names another file.

Restart the daemon after changing `pigeon.toml`. Changes made with the `pigeon` command need no restart.

---

## Before you start

Check that outbound port 25 works, from the server:

```bash
nc -vz gmail-smtp-in.l.google.com 25
```

Forwarding needs it. A [relay](#sending-through-a-relay) carries the mail your own applications submit; forwarded mail always goes straight to the destination's mail server.

Set reverse DNS with whoever gave you the address. It has to be the name in `hostname`, and that name has to resolve to the address. `pigeon domain check` reports a mismatch. Behind NAT, list the public address in `self_addresses`.

## Certificates

Pigeon does not obtain certificates. With certbot:

```bash
sudo apt-get install -y certbot
sudo install -m0755 packaging/certbot-deploy-hook /etc/letsencrypt/renewal-hooks/deploy/pigeon
sudo certbot certonly --standalone -d mx.example.com
sudo RENEWED_LINEAGE=/etc/letsencrypt/live/mx.example.com /etc/letsencrypt/renewal-hooks/deploy/pigeon
```

The hook copies the certificate and key to `/var/lib/pigeon/tls`. certbot's own copy of the key is readable by root alone, and Pigeon does not run as root. The last line runs the hook by hand for the first certificate; certbot runs it after each renewal.

Uncomment `tls_certificate` and `tls_private_key` in `pigeon.toml` and restart:

```bash
sudo systemctl restart pigeond
```

The daemon reads renewed files by itself within 15 minutes, for both ports. With alerts configured, it emails you once a day from two weeks before expiry.

## Alerts

```toml
[alerts]
enabled  = true
identity = "pigeon@some-other-domain.example"
to       = "you@your-mailbox.example"
```

The identity must not be on a domain this server carries: an alert about a broken domain cannot be sent from that domain. Add this server to the identity's SPF record, restart the daemon, and test it:

```bash
sudo -u pigeon pigeon alerts test
```

## Sending from your own applications

Submission needs a certificate:

```toml
[smtp.submission]
listen = "0.0.0.0:587"
tls_certificate = "/var/lib/pigeon/tls/fullchain.pem"
tls_private_key = "/var/lib/pigeon/tls/privkey.pem"
```

```bash
sudo systemctl restart pigeond
sudo -u pigeon pigeon domain outbound example.com on
sudo -u pigeon pigeon auth add phone
sudo -u pigeon pigeon auth allow phone you@example.com
```

The password is printed once. A credential can send nothing until an address is allowed and the domain has sending turned on. [OUTBOUND.md](OUTBOUND.md) has the rules in full.

## Sending through a relay

For your applications' mail, when the server's address has no reputation or a provider requires it. Put the password in a file in the secrets directory:

```bash
sudo -u pigeon sh -c 'umask 077; cat > /var/lib/pigeon/secrets/upstream.pw'
```

Paste the password, press Enter, then Ctrl-D. Then name the relay and point a domain at it:

```bash
sudo -u pigeon pigeon relay add upstream smtp.provider.example --username you@example.com --secret upstream.pw
sudo -u pigeon pigeon domain relay example.com upstream
```

`--secret` is the name of the file, not a path and not the password.

Pigeon logs in only over TLS, and only to a server whose certificate is valid for the name you gave. Otherwise the message waits in the queue with the reason.

Add the relay to the domain's SPF record. Reports about failed deliveries do not go through it.

## Docker

```bash
docker build -f packaging/Dockerfile -t pigeon .
sudo install -d -m0755 /etc/pigeon
sudo install -m0644 packaging/pigeon.toml /etc/pigeon/pigeon.toml
```

Set `hostname` in `/etc/pigeon/pigeon.toml`, then:

```bash
docker volume create pigeon
docker run --rm -v pigeon:/var/lib/pigeon -v /etc/pigeon:/etc/pigeon:ro --entrypoint pigeon pigeon srs init
docker run -d --name pigeon --restart unless-stopped -p 25:25 -p 587:587 -v pigeon:/var/lib/pigeon -v /etc/pigeon:/etc/pigeon:ro pigeon
docker exec pigeon pigeon health
```

Every `pigeon` command in these documents runs as `docker exec pigeon pigeon ...`.

SPF, blocklists and the per-address limit depend on the address each connection came from. Check in `docker logs pigeon` that it is the sender's and not Docker's own; IPv6 needs IPv6 turned on for the Docker network.

---

## Common first problems

**Nothing arrives, and `domain check` is clean.** Check that port 25 is reachable from outside: `nc -vz mx.example.com 25` from another network. Cloud firewalls often block it by default.

**`450` for a new domain.** It accepts no mail until its MX record points here, and tells senders to try again. `pigeon domain show` gives its status, and `pigeon domain check` what is missing.

**Mail arrives but lands in spam.** Check reverse DNS and SPF, both of which `pigeon domain check` reports. Give DMARC reports a week before changing anything else.

**`domain check` says the DKIM record does not match.** The record is compared on its `p=` tag, so the difference is real and not formatting. The usual cause is a provider that split the record and dropped a character. Paste it again.

**Everything is refused with 452.** The spool filesystem is below the disk floor. `pigeon health` shows the free space.

**A sender gets `550 5.7.1 Rejected by the DMARC policy`.** Their domain publishes `p=reject`, and neither its SPF record nor a DKIM signature vouches for the message. The fix is in their DNS. Two cases are not the sender's fault: a mailing list that changes messages and keeps the author's address, which cannot be excused one list at a time, and a backup MX of yours, whose address goes under `trusted` in `[abuse]`.

**The daemon does not start.** `journalctl -u pigeond -n 20` has the reason: a permission, a missing file, or a port that is taken. After five attempts in a minute systemd stops trying. Once it is fixed:

```bash
sudo systemctl reset-failed pigeond
sudo systemctl start pigeond
```
