# CLI reference

`pigeon` manages the server. `pigeond` is the daemon, and systemd runs it.

```text
pigeon <noun> <verb> [target] [options]
```

A noun on its own prints its help, except `pigeon domains`, which lists them. Every command takes `--help`, and `pigeon --version` prints the version.

Commands open the database directly, whether or not the daemon is running. The daemon checks for changes once a second and applies them itself. Run them as the user the daemon runs as: `sudo -u pigeon pigeon ...`.

## Options every command takes

| Option | Meaning |
|---|---|
| `--config <path>` | the configuration file; also `PIGEON_CONFIG`. Without it, `/etc/pigeon/pigeon.toml` when that exists |
| `--db <path>` | act on this database and read no configuration; also `PIGEON_DB` |
| `--json` | machine-readable output, described [below](#json-output) |
| `--dry-run` | check the change and report it, without making it |

There are no prompts. A command that deletes things prints what it would delete and stops, until it is given `--yes`.

## Domains

```bash
pigeon domain add <domain> [--to <address>]     # create it, with a DKIM key
pigeon domain show <domain>
pigeon domain check <domain>                    # compare its DNS with what this host needs
pigeon domain forward <domain> <address>        # its default destination
pigeon domain outbound <domain> on|off          # sending through port 587
pigeon domain relay <domain> <relay>|direct     # where its applications' mail goes out
pigeon domain ed25519 <domain>                  # add a second signing key
pigeon domain enable|disable <domain>           # receiving mail
pigeon domain remove <domain> --yes

pigeon domains                                  # list all
pigeon domains check                            # check all
```

Changing the default destination moves every alias that has none of its own, and the catch-all.

`domain remove` deletes the domain's aliases, credentials' grants and DKIM key record. Adding the domain again makes a new key, which needs a new DNS record.

### Checking DNS

| Level | Meaning |
|---|---|
| `FATAL` | the domain cannot receive mail here. A running domain stops accepting it |
| `ERROR` | mail works, and is likely to be refused or filed as spam |
| `WARN` | mail works, and something should be tightened |
| `INFO` | for information |

A domain goes live once a check confirms that its MX record points at this host. The check that finds this turns it on; the daemon looks every 15 minutes. `disable` keeps a domain off whatever its DNS says.

A lookup that got no answer is listed as not checked, and changes nothing.

The host's reverse DNS is checked too, and never changes the exit code.

## Aliases

```bash
pigeon alias list <domain>
pigeon alias add <domain> <names> [--to <addresses>] [--reject]
pigeon alias remove <domain> <names>
pigeon alias remove <domain> --all --yes
```

Names and addresses are comma-separated. Without `--to` an alias uses the domain's default.

A name may hold one `*`, quoted so that the shell leaves it alone: `'shop-*'`. `--reject` makes a rule that refuses its address.

The most specific rule wins, whether it forwards or refuses:

```text
exact alias, then wildcard (most literal characters), then catch-all, then refuse
```

So `hell*` set to refuse does not stop an exact `hello`.

`hello+tag@` is routed as `hello@`.

A change that would make mail go round in circles is refused, through any number of domains on this host.

## Catch-all

```bash
pigeon catchall add <domain> [--to <addresses>]
pigeon catchall remove <domain>
```

It takes every address no rule claims. Every address on the domain is then accepted, including those spammers guess.

## Destinations

```bash
pigeon destination list
pigeon destination replace <old> <new> [--domain <domain>]
```

`replace` changes every alias, catch-all and domain default that uses the address, on all domains or one.

## Tracing an address

```bash
pigeon route inbound <address>
```

It prints the rule that matches and where the mail goes. The exit code is 1 when the address is refused.

## Sending

```bash
pigeon auth add <name>
pigeon auth list
pigeon auth allow <name> <address>              # or '*@example.com'
pigeon auth revoke <name> <address>
pigeon auth disable|enable <name>
pigeon auth remove <name> --yes

pigeon relay add <name> <host> [--port 587] [--username <user>] [--secret <file name>]
pigeon relay list

pigeon send --from <address> --to <address> [--subject <text>]
```

See [OUTBOUND.md](OUTBOUND.md). `send` is for checking that mail can leave this host: it is not queued, signed or checked against a grant.

## Queue

```bash
pigeon queue list [--all] [--limit <n>]
pigeon queue show <message>
pigeon queue retry [<message>] [--domain <domain>]
pigeon queue freeze [<message>] [--domain <domain>]
pigeon queue thaw [<message>] [--domain <domain>]
```

With neither a message nor `--domain`, a command applies to everything waiting.

Freezing stops attempts, not the clock: after five days the message expires and its sender is told. `retry` also thaws. A message that has been delivered or has failed cannot be retried, and there is no command to delete one.

## Import and a second node

```bash
pigeon import csv <file> --dry-run
pigeon import csv <file> [--merge|--replace] [--yes]
pigeon config export [<file>]
pigeon config checksum
```

The file has the columns `config export` writes. `--merge` keeps what is there and refuses an alias that differs. `--replace` first removes the aliases and catch-all of the domains in the file. A new domain gets a DKIM key and accepts no mail until its DNS points here.

Two hosts with the same routing have the same checksum. See [CLUSTER.md](CLUSTER.md).

## Keeping it running

```bash
pigeon health
pigeon backup <file>
pigeon verify [<file>]
pigeon alerts test
pigeon srs init
pigeon srs keys
pigeon srs rotate
```

`health` exits with 3 when a domain has stopped or mail has waited more than a day.

`backup` copies the database while the daemon runs, checks the copy, and never overwrites a file. The DKIM keys and the SRS keys are not in it.

`verify` checks a database or a backup, and says whether a problem is damage or a newer schema.

`srs init` creates the keys that sign return paths, once, before the first start. `rotate` adds a new one and keeps the old ones, which `keys` lists with the date each may be deleted.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | done, or healthy |
| 1 | the command could not be carried out, or needs `--yes` |
| 2 | the command line is wrong |
| 3 | a check ran and the answer was no |
| 4 | the database refused, for example because the domain does not exist |

## JSON output

`--json` output is versioned, and holds to these rules for failures too.

- Standard output holds exactly one JSON value. Notes and warnings go to standard error.
- `format_version` is on every response. It is 1, and changes only when this format does.
- `error` is always there: `null`, or an object with a `code` to match on and a `message` for people.
- A field a command can produce is always present, and `null` when it has no value. Empty lists are `[]`.
- Lists have a fixed order, so the same database gives the same output.

```json
{ "format_version": 1, "error": { "code": "no_such_domain", "message": "no such domain: nope.test" } }
```

The codes are `no_such_domain`, `domain_exists`, `alias_exists`, `invalid_address`, `invalid_configuration`, `reject_with_destinations`, `catchall_needs_destination`, `confirmation_required`, `schema_too_new`, `unreadable_configuration`, `database`, `dkim`, `configuration` and `usage`.

A command line that cannot be parsed is the exception: it prints help on standard error and exits with 2.
