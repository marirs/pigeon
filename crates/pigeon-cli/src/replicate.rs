//! `pigeon config export|checksum`: keeping two nodes saying the same thing.
//!
//! A second Pigeon is a **shared-nothing** node: its own database, its own
//! spool, its own queue. Two MX records point at both, senders pick one, and
//! neither node knows what the other is doing. That is the whole availability
//! design, and it works because a forwarder holds no shared mutable state —
//! there are no mailboxes to keep in step, and a message belongs entirely to
//! the node that answered `250` for it.
//!
//! What *does* have to match is the read-mostly part: which domains are
//! carried, where their mail goes, and which keys sign it. A node whose routing
//! is behind refuses recipients the other accepts, which looks to a sender like
//! intermittent rejection and to an operator like nothing at all.
//!
//! # Export and apply, not replicate
//!
//! There is no replication protocol. The routing configuration is exported as
//! the same CSV `pigeon import` already reads, applied on the other node, and
//! compared with a checksum. Every part of that is a thing that already exists
//! and can be inspected by a person.
//!
//! A protocol would mean a listener, an authentication scheme and a conflict
//! rule for simultaneous edits — three new failure modes, on a host whose
//! configuration changes when somebody adds an alias. Copying a file and
//! comparing a checksum has one failure mode, and it is visible.
//!
//! # What the checksum covers, and what it cannot
//!
//! Domains, aliases, destinations and the public half of every active DKIM key:
//! everything that decides where mail goes and who signs it. The private keys
//! are files and not in the export. An import takes over the ones it finds in
//! the keys directory, so they are copied first.

use std::io::Write;

/// `pigeon config export`.
///
/// Deterministic: the same configuration produces byte-identical output on both
/// nodes, so a diff means a real difference rather than a different row order.
pub fn export(
    conn: &rusqlite::Connection,
    to: Option<&std::path::Path>,
    json: bool,
) -> anyhow::Result<u8> {
    let text = render(conn)?;

    match to {
        Some(path) => {
            let mut file = std::fs::File::create(path)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;

            if json {
                crate::json::ok(serde_json::json!({
                    "exported": path.display().to_string(),
                    "checksum": checksum(conn, &text)?,
                }));
            } else {
                println!("Wrote {}.\n", path.display());
                println!("  Checksum  {}\n", checksum(conn, &text)?);
                println!(
                    "Copy the keys directory to the other node, then:\n  \
                     pigeon import csv {} --replace --yes\n  \
                     pigeon config checksum",
                    path.display()
                );
                println!(
                    "\nThe private keys are not in the file. A node without them signs with\n\
                     keys that DNS does not publish, and its checksum differs."
                );
            }
        }
        None => print!("{text}"),
    }
    Ok(crate::exit::OK)
}

/// `pigeon config checksum`: one line to compare between nodes.
pub fn print_checksum(conn: &rusqlite::Connection, json: bool) -> anyhow::Result<u8> {
    let sum = checksum(conn, &render(conn)?)?;

    if json {
        crate::json::ok(serde_json::json!({ "checksum": sum }));
    } else {
        println!("{sum}");
    }
    Ok(crate::exit::OK)
}

/// The exported form: the CSV `pigeon import` reads.
///
/// One row per rule and destination, sorted, so two nodes with the same routing
/// produce the same bytes.
///
/// A rule that uses its domain's default is written with that address. The
/// format has no way to say "the default", on purpose (`M1-IMPORT.md` I-1), and
/// both nodes then deliver to the same place.
fn render(conn: &rusqlite::Connection) -> anyhow::Result<String> {
    let mut rows: Vec<String> = Vec::new();

    for domain in pigeon_db::repo::list_domains(conn)? {
        if domain.catchall {
            let destination = crate::import::plan::effective_catchall(conn, &domain.name)?
                .ok_or_else(|| no_destination("*", &domain.name))?;
            rows.push(format!("*@{},{destination},forward", domain.name));
        }

        for alias in pigeon_db::repo::list_aliases(conn, &domain.name)? {
            let address = format!("{}@{}", alias.pattern, domain.name);
            if alias.reject {
                rows.push(format!("{address},,reject"));
            } else if alias.destinations.is_empty() {
                let default = domain
                    .default_destination
                    .as_deref()
                    .ok_or_else(|| no_destination(&alias.pattern, &domain.name))?;
                rows.push(format!("{address},{default},forward"));
            } else {
                rows.extend(
                    alias
                        .destinations
                        .iter()
                        .map(|destination| format!("{address},{destination},forward")),
                );
            }
        }
    }

    rows.sort();
    Ok(format!(
        "address,destination,kind\n{}",
        rows.iter()
            .map(|row| format!("{row}\n"))
            .collect::<String>()
    ))
}

fn no_destination(pattern: &str, domain: &str) -> anyhow::Error {
    anyhow::anyhow!("{pattern}@{domain} has no destination, and {domain} has no default")
}

/// SHA-256 over the export, the domains and their signing keys, shortened to
/// what a person can read over a phone.
///
/// The domains are listed because one without rules has no row. The public keys
/// are, because two nodes that sign with different keys cannot both match DNS.
fn checksum(conn: &rusqlite::Connection, export: &str) -> anyhow::Result<String> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(export);
    // Both lists come back in a fixed order.
    for domain in pigeon_db::repo::list_domains(conn)? {
        hasher.update(format!("domain {}\n", domain.name));
    }
    for key in pigeon_db::repo::active_dkim_keys(conn)? {
        hasher.update(format!(
            "key {} {} {} {}\n",
            key.domain, key.selector, key.algorithm, key.public_key
        ));
    }
    Ok(hasher
        .finalize()
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn migrated() -> rusqlite::Connection {
        let dir = std::env::temp_dir().join(format!(
            "pigeon-replicate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pigeon.db");
        let mut conn = pigeon_db::open(&path).unwrap();
        pigeon_db::migrate(&mut conn, &path).unwrap();
        conn
    }

    #[test]
    fn an_export_is_deterministic() {
        // The whole point: two nodes with the same routing produce the same
        // bytes, so a diff means a real difference rather than a different row
        // order out of SQLite.
        let conn = migrated();
        let me = pigeon_db::repo::Address::parse("me@example.net").unwrap();
        pigeon_db::repo::add_domain(&conn, "example.com", Some(&me)).unwrap();
        pigeon_db::repo::add_alias(
            &conn,
            "example.com",
            "hello",
            pigeon_db::repo::AliasKind::Forward,
            &[],
        )
        .unwrap();

        let first = render(&conn).unwrap();
        let second = render(&conn).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            checksum(&conn, &first).unwrap(),
            checksum(&conn, &second).unwrap()
        );
    }

    #[test]
    fn a_changed_rule_changes_the_checksum() {
        // Otherwise the comparison is decoration.
        let conn = migrated();
        let me = pigeon_db::repo::Address::parse("me@example.net").unwrap();
        pigeon_db::repo::add_domain(&conn, "example.com", Some(&me)).unwrap();
        let before = checksum(&conn, &render(&conn).unwrap()).unwrap();

        pigeon_db::repo::add_alias(
            &conn,
            "example.com",
            "hello",
            pigeon_db::repo::AliasKind::Forward,
            &[],
        )
        .unwrap();
        assert_ne!(before, checksum(&conn, &render(&conn).unwrap()).unwrap());
    }

    #[test]
    fn a_rejecting_alias_survives_the_round_trip_as_a_rejection() {
        // A reject rule exported as an ordinary alias would quietly start
        // delivering on the other node — the one difference in this format that
        // changes what happens to somebody's mail.
        let conn = migrated();
        let me = pigeon_db::repo::Address::parse("me@example.net").unwrap();
        pigeon_db::repo::add_domain(&conn, "example.com", Some(&me)).unwrap();
        pigeon_db::repo::add_alias(
            &conn,
            "example.com",
            "nope",
            pigeon_db::repo::AliasKind::Reject,
            &[],
        )
        .unwrap();

        let text = render(&conn).unwrap();
        assert!(
            text.contains("nope@example.com,,reject"),
            "a reject rule was not exported as one:\n{text}"
        );
    }

    #[test]
    fn a_domain_default_is_not_exported_as_a_catch_all() {
        // On the other node that row would accept every address on the domain.
        let conn = migrated();
        let me = pigeon_db::repo::Address::parse("me@example.net").unwrap();
        pigeon_db::repo::add_domain(&conn, "example.com", Some(&me)).unwrap();
        assert_eq!(render(&conn).unwrap(), "address,destination,kind\n");

        pigeon_db::repo::set_catchall(&conn, "example.com", None).unwrap();
        assert_eq!(
            render(&conn).unwrap(),
            "address,destination,kind\n*@example.com,me@example.net,forward\n"
        );
    }

    #[test]
    fn a_different_signing_key_changes_the_checksum() {
        let node_signing_with = |public_key: &str| {
            let conn = migrated();
            pigeon_db::repo::add_domain(&conn, "example.com", None).unwrap();
            pigeon_db::repo::add_dkim_key(&conn, "example.com", "sel", public_key, "k.key")
                .unwrap();
            checksum(&conn, &render(&conn).unwrap()).unwrap()
        };
        assert_eq!(node_signing_with("AAAA"), node_signing_with("AAAA"));
        assert_ne!(node_signing_with("AAAA"), node_signing_with("BBBB"));
    }
}
