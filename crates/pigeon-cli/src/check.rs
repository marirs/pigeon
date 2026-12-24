//! `pigeon domain check` and `pigeon domains check`.
//!
//! What a domain's DNS says, compared with what this host needs it to say.
//! The output is written to be acted on: every finding names what was observed
//! and, where one exists, the exact record to publish. An operator should never
//! have to work out what to type from a description of what is wrong.
//!
//! # Exit codes carry the verdict
//!
//! Because this is what a monitoring system reads, and parsing prose to decide
//! whether to page someone is how monitoring breaks. A `Fatal` finding exits
//! non-zero; anything less exits zero, because mail still flows.

use pigeon_dns::validate::{Expected, ExpectedDkim, Report, Severity};

/// How a check records a domain going live.
///
/// Opening for writing is left until a domain needs it, so an account that can
/// only read the database, such as a monitoring agent, can still run the check.
pub type OpenForWriting<'a> = &'a dyn Fn() -> anyhow::Result<rusqlite::Connection>;

/// Check one domain.
pub fn one(
    conn: &rusqlite::Connection,
    config: &pigeon_config::Config,
    domain: &str,
    json: bool,
    open_for_writing: Option<OpenForWriting<'_>>,
) -> anyhow::Result<u8> {
    let name = domain.to_ascii_lowercase();
    if !pigeon_db::repo::list_domains(conn)?
        .iter()
        .any(|d| d.name == name)
    {
        return Err(pigeon_db::DbError::NoSuchDomain(name).into());
    }
    let (host, reports) = run(conn, config, &[name])?;
    let report = reports.into_iter().next().expect("one domain, one report");
    let activated = activate_ready(conn, std::slice::from_ref(&report), open_for_writing)?;

    if json {
        let mut value = render_json(&report, &activated);
        value["host"] = render_json(&host, &[]);
        crate::json::ok(value);
    } else {
        print_report(&report, &activated);
        print_host(&host);
    }
    Ok(verdict(std::slice::from_ref(&report)))
}

/// Check every domain.
pub fn all(
    conn: &rusqlite::Connection,
    config: &pigeon_config::Config,
    json: bool,
    open_for_writing: Option<OpenForWriting<'_>>,
) -> anyhow::Result<u8> {
    let names: Vec<String> = pigeon_db::repo::list_domains(conn)?
        .into_iter()
        .map(|d| d.name)
        .collect();

    if names.is_empty() {
        if json {
            crate::json::ok(serde_json::json!({ "domains": [] }));
        } else {
            println!("No domains yet.\n  pigeon domain add example.com --to you@example.net");
        }
        return Ok(crate::exit::OK);
    }

    let (host, reports) = run(conn, config, &names)?;
    let activated = activate_ready(conn, &reports, open_for_writing)?;

    if json {
        crate::json::ok(serde_json::json!({
            "host": render_json(&host, &[]),
            "domains": reports.iter().map(|r| render_json(r, &activated)).collect::<Vec<_>>(),
        }));
    } else {
        for (n, report) in reports.iter().enumerate() {
            if n > 0 {
                println!();
            }
            print_report(report, &activated);
        }
        print_host(&host);
    }
    Ok(verdict(&reports))
}

/// Put every new domain whose DNS is confirmed live, and name those that went.
///
/// The daemon does the same on its own schedule. Doing it here means the check
/// that reports a domain ready is also the one that starts its mail.
fn activate_ready(
    conn: &rusqlite::Connection,
    reports: &[Report],
    open_for_writing: Option<OpenForWriting<'_>>,
) -> anyhow::Result<Vec<String>> {
    let Some(open_for_writing) = open_for_writing else {
        return Ok(Vec::new());
    };
    let domains = pigeon_db::repo::list_domains(conn)?;
    let ready: Vec<&str> = reports
        .iter()
        .filter(|r| r.may_go_live())
        .map(|r| r.domain.as_str())
        .filter(|name| {
            domains
                .iter()
                .any(|d| d.name == *name && d.status != "active" && d.status != "error")
        })
        .collect();
    if ready.is_empty() {
        return Ok(Vec::new());
    }

    let activate = || -> anyhow::Result<Vec<String>> {
        let writable = open_for_writing()?;
        let mut activated = Vec::with_capacity(ready.len());
        for name in &ready {
            if pigeon_db::repo::activate_domain(&writable, name)? {
                activated.push(name.to_string());
            }
        }
        Ok(activated)
    };
    // The verdict on the DNS stands whether or not this account may write, so
    // a failure here is a note and not an error.
    Ok(activate().unwrap_or_else(|e| {
        eprintln!("could not mark {} live: {e}", ready.join(", "));
        eprintln!("A running pigeond does it at its next check, within 15 minutes.");
        Vec::new()
    }))
}

/// Resolve and check, on a runtime of its own. Returns the report about this
/// host, then one for each domain.
///
/// The CLI is otherwise synchronous, and making it async everywhere for one
/// command would be paying for the whole tool to look like a daemon.
fn run(
    conn: &rusqlite::Connection,
    config: &pigeon_config::Config,
    domains: &[String],
) -> anyhow::Result<(Report, Vec<Report>)> {
    let expectations: Vec<(String, Expected)> = domains
        .iter()
        .map(|name| {
            // Every active key. A domain with none signs nothing, so there is
            // no record to compare and no finding to make — silence rather than
            // a complaint about an absence nobody asked for. A domain with two
            // is publishing RSA and Ed25519 together, and a selector that is
            // signed with but not published verifies nothing at a receiver that
            // prefers it.
            let dkim: Vec<ExpectedDkim> = pigeon_db::repo::dkim_keys_for(conn, name)
                .unwrap_or_default()
                .into_iter()
                .filter(|k| k.state == "active")
                .map(|k| ExpectedDkim {
                    selector: k.selector.clone(),
                    record: record_for(&k),
                })
                .collect();
            (
                name.clone(),
                Expected {
                    hostname: config.hostname.clone(),
                    // Left to the caller to fill in when it knows: the CLI does
                    // not bind a listener, so what it could offer here is a
                    // guess about interfaces, and a guess would produce a
                    // mismatch warning nobody can act on.
                    addresses: Vec::new(),
                    dkim,
                },
            )
        })
        .collect();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    runtime.block_on(async move {
        let resolver = pigeon_dns::SystemResolver::from_system()
            .map_err(|e| anyhow::anyhow!("cannot build a resolver: {e}"))?;

        // The addresses the operator listed, or else the ones the host's name
        // has. Asking the network interfaces would find private ones behind NAT.
        let mut addresses = config.smtp.inbound.self_addresses.clone();
        if addresses.is_empty() {
            addresses = resolver
                .lookup_a(&config.hostname)
                .await
                .unwrap_or_default();
        }
        let host = pigeon_dns::validate::check_host(&resolver, &config.hostname, &addresses).await;

        let mut reports = Vec::with_capacity(expectations.len());
        for (name, expected) in &expectations {
            reports.push(pigeon_dns::validate::check(&resolver, name, expected).await);
        }
        Ok((host, reports))
    })
}

/// Non-zero when any domain cannot carry mail.
///
/// Only `Fatal`. A missing SPF record is worth fixing and is not worth waking
/// somebody at three in the morning, and an exit code that cannot tell the
/// difference gets ignored.
/// The record a key should publish, which differs by algorithm.
///
/// `k=ed25519` is what tells a receiver the `p=` value is not RSA. Publishing
/// an Ed25519 key without it produces a record that verifies nothing.
fn record_for(key: &pigeon_db::repo::DkimKey) -> String {
    if key.algorithm == "ed25519" {
        format!("v=DKIM1; k=ed25519; p={}", key.public_key)
    } else {
        format!("v=DKIM1; k=rsa; p={}", key.public_key)
    }
}

fn verdict(reports: &[Report]) -> u8 {
    if reports.iter().all(Report::passes) {
        crate::exit::OK
    } else {
        crate::exit::FAILED
    }
}

fn render_json(report: &Report, activated: &[String]) -> serde_json::Value {
    serde_json::json!({
        "domain": report.domain,
        "passes": report.passes(),
        "activated": activated.contains(&report.domain),
        "findings": report.findings.iter().map(|f| serde_json::json!({
            "severity": f.severity.as_str(),
            "check": f.check,
            "detail": f.detail,
            "fix": f.fix,
        })).collect::<Vec<_>>(),
        // Reported rather than folded into the findings: a check that could not
        // run is not a check that failed, and a consumer deciding whether to
        // alert needs to see the difference.
        "unchecked": report.unknown,
    })
}

fn print_report(report: &Report, activated: &[String]) {
    println!("{}\n", report.domain);
    print_findings(report);
    if activated.contains(&report.domain) {
        println!("\n  This domain is now active and accepts mail.");
    }
}

/// The host's own findings, when there are any. They never change the verdict:
/// reverse DNS decides how far mail from here is trusted, not whether it moves.
fn print_host(host: &Report) {
    if !host.findings.is_empty() || !host.unknown.is_empty() {
        println!("\nThis host, {}\n", host.domain);
        print_findings(host);
    }
}

fn print_findings(report: &Report) {
    if report.findings.is_empty() && report.unknown.is_empty() {
        println!("  Everything this host needs is published.");
        return;
    }

    // Worst first: the thing that stops mail is the thing to read.
    let mut findings: Vec<_> = report.findings.iter().collect();
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));

    for f in findings {
        println!("  {:<8} {}", label(f.severity), f.detail);
        if let Some(fix) = &f.fix {
            println!("           publish: {fix}");
        }
    }

    for u in &report.unknown {
        println!("  {:<8} could not be checked: {u}", label(Severity::Info));
    }

    if !report.passes() {
        println!("\n  This domain cannot carry mail until the fatal findings are fixed.");
    }
}

fn label(severity: Severity) -> &'static str {
    match severity {
        Severity::Fatal => "FATAL",
        Severity::Error => "ERROR",
        Severity::Warning => "WARN",
        Severity::Info => "INFO",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A migrated database holding one new domain, removed when dropped.
    struct Database(std::path::PathBuf);

    impl Database {
        fn with_new_domain(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("pigeon-check-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let database = Self(dir);
            let path = database.path();
            let mut conn = pigeon_db::open(&path).unwrap();
            pigeon_db::migrate(&mut conn, &path).unwrap();
            pigeon_db::repo::add_domain(&conn, "example.com", None).unwrap();
            database
        }

        fn path(&self) -> std::path::PathBuf {
            self.0.join("pigeon.db")
        }

        fn status(&self) -> String {
            let conn = pigeon_db::open_read_only(&self.path()).unwrap();
            pigeon_db::repo::list_domains(&conn).unwrap()[0]
                .status
                .clone()
        }
    }

    impl Drop for Database {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn report(mail_exchange_confirmed: bool) -> Report {
        Report {
            domain: "example.com".into(),
            mail_exchange_confirmed,
            ..Report::default()
        }
    }

    #[test]
    fn a_passing_check_puts_a_new_domain_live() {
        let database = Database::with_new_domain("live");
        let conn = pigeon_db::open_read_only(&database.path()).unwrap();
        let open = || Ok(pigeon_db::open(&database.path())?);

        assert!(
            activate_ready(&conn, &[report(false)], Some(&open))
                .unwrap()
                .is_empty()
        );
        assert_eq!(database.status(), "new", "an unconfirmed domain went live");

        assert_eq!(
            activate_ready(&conn, &[report(true)], Some(&open)).unwrap(),
            ["example.com"]
        );
        assert_eq!(database.status(), "active");
    }

    #[test]
    fn a_check_without_write_access_still_reports() {
        let database = Database::with_new_domain("read-only");
        let conn = pigeon_db::open_read_only(&database.path()).unwrap();
        let denied = || anyhow::bail!("permission denied");

        assert!(
            activate_ready(&conn, &[report(true)], Some(&denied))
                .unwrap()
                .is_empty()
        );
        assert_eq!(database.status(), "new");
    }
}
