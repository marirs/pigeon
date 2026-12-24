//! The submission listener: mail *from* this host's users, on port 587.
//!
//! Everything about it is the inverse of port 25. The MX takes mail from
//! strangers for addresses it carries; submission takes mail from authenticated
//! applications for addresses anywhere. Which means the two questions swap
//! places: the MX asks "do I carry this recipient?", and this asks "may this
//! principal use this sender?".
//!
//! # It is an open relay if any one of these is wrong
//!
//! 1. **No authentication, no transaction.** `MAIL FROM` before `AUTH` is
//!    refused. This is the whole difference between a submission service and
//!    an open relay, and it is checked here rather than trusted from the
//!    session, which knows about authentication but not about policy.
//! 2. **No TLS, no authentication.** Enforced in the session: `AUTH` is not
//!    offered or accepted in the clear.
//! 3. **The sender must be granted.** A principal may only use addresses its
//!    grants name, in the envelope and in the `From:` and `Sender:` headers.
//!    Without this, one compromised credential sends as everybody on the host.
//! 4. **The domain must allow it.** Its DNS has been confirmed and an operator
//!    has turned sending on (`pigeon domain outbound <domain> on`).
//!
//! Recipients may be anywhere: relaying to arbitrary destinations is the point
//! of submission, and what bounds it is who is sending. One on a domain carried
//! here follows that domain's routing rules, because its mail exchanger is this
//! machine.
//!
//! # Signed as the author's domain
//!
//! A submitted message is signed with the key of the domain in its `From:`
//! header, the one DMARC compares a signature with. That is a domain this host
//! carries, which is what the grant guarantees.

use std::sync::Arc;

use pigeon_smtp::{Connection, DataError, Message, MessageSink, Recipient};

use crate::{Auth, Queue, routing};

/// The sink behind port 587.
#[derive(Clone)]
pub struct SubmissionSink {
    pub spool: pigeon_spool::Spool,
    pub queue: Queue,
    pub auth: Auth,
    pub counter: Arc<std::sync::atomic::AtomicU64>,
    pub boot: u32,
    /// Per-principal rate limits, shared across connections.
    pub limits: Arc<Limits>,
    pub disk: Arc<crate::Disk>,
    /// Bounds concurrent password checks: see [`MAX_PASSWORD_CHECKS`].
    pub password_checks: Arc<tokio::sync::Semaphore>,
}

/// How many passwords are checked at once.
///
/// Argon2 is slow and takes megabytes on purpose, and anybody can make this
/// host run it. The bound is what keeps a flood of guesses from taking every
/// core and the memory with it.
pub const MAX_PASSWORD_CHECKS: usize = 2;

/// What one mail transaction on the submission port knows.
pub struct Transaction {
    /// The runtime pinned at `MAIL FROM`, as on the inbound path.
    pub runtime: Arc<crate::Runtime>,
    /// Who is sending. `None` is unauthenticated, which cannot reach `DATA`.
    pub principal: Option<Principal>,
    pub sender: String,
    plan: routing::Plan,
}

/// An authenticated application, resolved once at `AUTH`.
///
/// Carried through the session as `id:username`, because the session deals in
/// strings and this path must not re-read the credential mid-transaction: the
/// principal that authorised the sender has to be the one that authenticated,
/// even if the row changes underneath.
#[derive(Debug, Clone)]
pub struct Principal {
    pub id: i64,
    pub name: String,
}

impl Principal {
    fn parse(carried: &str) -> Option<Self> {
        let (id, name) = carried.split_once(':')?;
        Some(Self {
            id: id.parse().ok()?,
            name: name.to_string(),
        })
    }
}

impl MessageSink for SubmissionSink {
    type Transaction = Transaction;

    fn begin(
        &self,
        _peer: std::net::SocketAddr,
        sender: &str,
        principal: Option<&str>,
    ) -> Self::Transaction {
        Transaction {
            runtime: self.auth.runtime.pin(),
            // The session hands over who authenticated; the id was resolved at
            // `AUTH` and carried in the name so this path never has to look a
            // credential up again mid-transaction.
            principal: principal.and_then(Principal::parse),
            sender: sender.to_string(),
            plan: routing::Plan::default(),
        }
    }

    async fn accepts_connection(&self, _peer: std::net::SocketAddr) -> Connection {
        if !self.disk.has_room() {
            tracing::error!("refusing submissions: the spool filesystem is nearly full");
            return Connection::Refuse("insufficient storage".into());
        }
        Connection::Accept
    }

    /// Check the credential, and resolve it to a principal id.
    ///
    /// Verifies *something* whether or not the username exists: returning early
    /// for an unknown user makes the response time say which usernames are
    /// real, and an attacker with a list of names learns them without guessing
    /// a single password.
    async fn authenticate(&self, username: &str, password: &str) -> Option<String> {
        let found = {
            let conn = self.queue.conn.lock().await;
            pigeon_db::repo::password_hash_for(&conn, username)
                .ok()
                .flatten()
        };
        let (id, hash) = match found {
            Some((id, hash)) => (Some(id), hash),
            None => (None, pigeon_auth::credential::dummy_hash().to_string()),
        };

        // Off the queue's connection and off the async threads. Every message
        // on port 25 needs that connection, so holding it here would let
        // strangers guessing passwords stop the host's mail.
        let permit = Arc::clone(&self.password_checks)
            .acquire_owned()
            .await
            .ok()?;
        let password = zeroize::Zeroizing::new(password.to_string()); // copy: crosses to a blocking thread
        let ok = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            pigeon_auth::credential::verify(&password, &hash).unwrap_or(false)
        })
        .await
        .unwrap_or(false);

        // The verification ran either way, which is the point.
        let id = id.filter(|_| ok)?;

        // Best effort: a credential that worked is a fact about the past, and
        // failing to record it must not fail the authentication that just
        // succeeded.
        let conn = self.queue.conn.lock().await;
        let _ = pigeon_db::repo::touch_principal(&conn, id);
        Some(format!("{id}:{username}"))
    }

    /// Record where a recipient goes.
    ///
    /// Relaying to arbitrary destinations is what submission is *for*. What
    /// bounds this port is who may send, checked before the message is queued.
    async fn accepts_recipient(
        &self,
        transaction: &mut Self::Transaction,
        address: &str,
        _accepted: &[String],
    ) -> Recipient {
        if transaction.principal.is_none() {
            // Unreachable through the server, which refuses `MAIL FROM` before
            // `AUTH`. Refused rather than asserted: an unauthenticated
            // transaction reaching here is a wiring bug, and the safe answer to
            // a bug on this path is "no".
            return Recipient::Reject;
        }

        match routing::onward(&transaction.runtime.snapshot, address) {
            Ok(destinations) => {
                let domain = domain_of(&transaction.sender);
                transaction.plan.record(address, domain, destinations);
                Recipient::Accept
            }
            Err(routing::Refusal::NoSuchUser) => Recipient::Reject,
            Err(routing::Refusal::NotAccepting) => Recipient::Defer,
        }
    }

    async fn deliver(
        &self,
        transaction: Self::Transaction,
        message: Message,
    ) -> Result<String, DataError> {
        self.submit(transaction, message).await
    }
}

/// How many messages a principal may submit, and how fast.
///
/// Per principal rather than per connection or per address: the credential is
/// the thing that gets compromised, and a limit on connections is one a
/// compromised credential simply opens more of.
///
/// A token bucket rather than a fixed window: a client that submits a burst on
/// the hour and nothing else is normal, and a fixed window refuses exactly that
/// while allowing twice the rate across a boundary.
#[derive(Debug)]
pub struct Limits {
    /// Messages per hour, sustained.
    per_hour: u32,
    /// How much of that may arrive at once.
    burst: u32,
    buckets: std::sync::Mutex<std::collections::HashMap<i64, Bucket>>,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: std::time::Instant,
}

impl Limits {
    pub fn new(per_hour: u32, burst: u32) -> Self {
        Self {
            per_hour,
            burst,
            buckets: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Take one token per recipient, or refuse.
    ///
    /// Per recipient because that is what a compromised credential sends: one
    /// message to a hundred people is a hundred deliveries. The bucket may go
    /// below zero, so a message to more people than the burst allows is sent
    /// once and paid for by waiting, rather than refused for ever.
    pub fn allow(&self, principal_id: i64, recipients: usize) -> bool {
        if self.per_hour == 0 {
            return true;
        }

        let mut buckets = match self.buckets.lock() {
            Ok(b) => b,
            Err(e) => e.into_inner(),
        };
        let now = std::time::Instant::now();
        let bucket = buckets.entry(principal_id).or_insert(Bucket {
            tokens: f64::from(self.burst),
            last: now,
        });

        let refill =
            now.duration_since(bucket.last).as_secs_f64() * f64::from(self.per_hour) / 3600.0;
        bucket.tokens = (bucket.tokens + refill).min(f64::from(self.burst));
        bucket.last = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= recipients as f64;
            true
        } else {
            false
        }
    }
}

impl SubmissionSink {
    /// Accept one submitted message.
    async fn submit(
        &self,
        transaction: Transaction,
        message: Message,
    ) -> Result<String, DataError> {
        let Some(principal) = transaction.principal.clone() else {
            tracing::error!("a submission reached DATA with no principal");
            return Err(DataError::Temporary);
        };

        // Every address the message claims to be from: the envelope's, and the
        // ones a recipient is shown. An application granted `alice@example.com`
        // that submits with `From: ceo@example.com` has authenticated as itself
        // and is sending as somebody else.
        //
        // Checked against the bytes that will be sent, after line endings are
        // normalised. A header hidden behind a bare CR is otherwise invisible
        // here and visible to the receiver.
        let payload = pigeon_auth::verify::Received::new(&message.body).normalise();
        let authors = match Authors::read(payload.as_bytes()) {
            Ok(authors) => authors,
            Err(why) => {
                tracing::warn!(principal = %principal.name, why, "refusing a submission");
                return Err(DataError::Rejected);
            }
        };
        let claimed = [
            Some(&transaction.sender),
            Some(&authors.from),
            authors.sender.as_ref(),
        ];
        for address in claimed.into_iter().flatten() {
            self.may_send_as(&transaction.runtime, &principal, address)
                .await?;
        }

        // The envelope as the session holds it, never the list of addresses
        // that were asked about: a recipient refused by the cap was in that
        // list and was never acknowledged.
        let recipients = &message.envelope.recipients;
        let group = match transaction.plan.groups(recipients) {
            Ok(mut groups) if groups.len() == 1 => groups.remove(0),
            Ok(groups) => {
                tracing::error!(groups = groups.len(), "a submission did not form one group");
                return Err(DataError::Temporary);
            }
            Err(e) => {
                tracing::error!(error = %e, "a recipient was acknowledged without a decision");
                return Err(DataError::Temporary);
            }
        };

        if !self.limits.allow(principal.id, recipients.len()) {
            tracing::warn!(principal = %principal.name, "rate limiting a submission");
            return Err(DataError::Temporary);
        }

        let id = self.next_id();

        let signing = transaction
            .runtime
            .keys
            .get(&domain_of(&authors.from).to_ascii_lowercase())
            .map(Vec::as_slice)
            .unwrap_or_default();
        let payload =
            match self
                .auth
                .pipeline
                .originate(payload.as_bytes(), &message.received, signing)
            {
                Ok(signed) => signed,
                Err(e) => {
                    tracing::error!(%id, error = %e, "cannot sign a submitted message");
                    return Err(DataError::Temporary);
                }
            };

        let spool_id = match pigeon_spool::SpoolId::new(&id) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(%id, error = %e, "generated an unusable spool identifier");
                return Err(DataError::Temporary);
            }
        };

        // Held to the end of this function, past the queue transaction.
        let pending = self.spool.begin(&spool_id);
        if let Err(e) = self.spool.install(&pending, &[payload.as_bytes()]).await {
            tracing::error!(%id, error = %e, "could not spool a submitted message");
            return Err(DataError::Temporary);
        }

        let acceptance = pigeon_spool::accept::Acceptance {
            spool_id,
            // The submitter's own address: a bounce goes back to them, not
            // through SRS, because this host is the origin rather than a hop.
            return_path: transaction.sender.clone(),
            original_sender: transaction.sender.clone(),
            size_bytes: payload.as_bytes().len() as i64,
            routing_revision: transaction.runtime.revision,
            routing_fingerprint: transaction.runtime.fingerprint.to_vec(),
            original_recipients: group.recipients.clone(),
            destinations: group
                .destinations
                .iter()
                .map(|d| pigeon_spool::accept::Destination {
                    address: d.address.clone(),
                    from_recipients: d.from_recipients.clone(),
                })
                .collect(),
        };

        let mut conn = self.queue.conn.lock().await;
        match pigeon_spool::accept(
            &mut conn,
            &self.queue.path,
            &[acceptance],
            crate::unix_now(),
        ) {
            Ok(_) => {
                tracing::info!(
                    %id,
                    principal = %principal.name,
                    from = %transaction.sender,
                    recipients = recipients.len(),
                    "submitted"
                );
                Ok(id)
            }
            Err(failure) => {
                if failure.spool_may_be_removed() {
                    // A file left behind is an orphan the sweep collects.
                    let _ = self.spool.remove(pending.id()).await;
                }
                tracing::error!(%id, error = %failure, "could not queue a submitted message");
                Err(DataError::Temporary)
            }
        }
    }

    /// Whether this application may send as `address` right now.
    ///
    /// Asked when the message arrives and not only at `MAIL FROM`: a policy
    /// checked once at the start of a conversation trusts everything after it.
    async fn may_send_as(
        &self,
        runtime: &crate::Runtime,
        principal: &Principal,
        address: &str,
    ) -> Result<(), DataError> {
        let granted = {
            let conn = self.queue.conn.lock().await;
            pigeon_db::repo::may_send_as(&conn, principal.id, address).unwrap_or(false)
        };
        if !granted {
            tracing::warn!(
                principal = %principal.name,
                %address,
                "refusing a submission: the address is not granted to this application"
            );
            return Err(DataError::Rejected);
        }

        let gate = runtime.snapshot.gate(domain_of(address));
        if gate.is_some_and(|g| g.allows_outbound()) {
            return Ok(());
        }
        tracing::warn!(
            principal = %principal.name,
            %address,
            "refusing a submission: the domain is not active or has sending turned off; \
             see `pigeon domain show` and `pigeon domain outbound`"
        );
        // A domain whose DNS stopped passing comes back by itself, so the
        // client is asked to retry. Sending turned off is a decision.
        match gate {
            Some(g) if g.outbound_enabled => Err(DataError::Temporary),
            _ => Err(DataError::Rejected),
        }
    }

    fn next_id(&self) -> String {
        use std::sync::atomic::Ordering;
        let secs = crate::unix_now();
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        format!("{secs:010}-{boot:08x}-s{n:06}", boot = self.boot)
    }
}

fn domain_of(address: &str) -> &str {
    address.rsplit_once('@').map_or("", |(_, domain)| domain)
}

/// Who a message says wrote it.
#[derive(Debug, PartialEq, Eq)]
struct Authors {
    from: String,
    /// Shown by some clients as "sent on behalf of", so it is a claim too.
    sender: Option<String>,
}

impl Authors {
    /// Read them, or say why they cannot be checked.
    ///
    /// Anything unclear is an error. The alternative is skipping the check for
    /// exactly the messages somebody took the trouble to make unclear.
    fn read(message: &[u8]) -> Result<Self, &'static str> {
        let mut from = header_values(message, "From");
        let mut sender = header_values(message, "Sender");
        // Receivers disagree about which of two counts.
        if from.len() > 1 || sender.len() > 1 {
            return Err("the message repeats its From: or Sender: header");
        }
        let from = from.pop().ok_or("the message has no From: header")?;
        let single = |value: &str| {
            single_mailbox(value).ok_or("a From: or Sender: header does not hold one plain address")
        };
        Ok(Self {
            from: single(&from)?,
            sender: sender.pop().as_deref().map(single).transpose()?,
        })
    }
}

/// Every value of a header, unfolded, in the header block only.
///
/// Names match without regard to case, and a space before the colon is ignored:
/// both are forms a receiver accepts.
fn header_values(message: &[u8], name: &str) -> Vec<String> {
    let mut values: Vec<String> = Vec::new();
    let mut in_wanted = false;
    for line in message.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if let Some(value) = values.last_mut().filter(|_| in_wanted) {
                value.push_str(&String::from_utf8_lossy(line));
            }
            continue;
        }
        let colon = line.iter().position(|b| *b == b':').unwrap_or(line.len());
        in_wanted = line[..colon]
            .trim_ascii_end()
            .eq_ignore_ascii_case(name.as_bytes());
        if in_wanted {
            let value = line.get(colon + 1..).unwrap_or_default();
            values.push(String::from_utf8_lossy(value).into_owned());
        }
    }
    values
}

/// The address in `alice@example.com` or `Alice <alice@example.com>`.
///
/// `None` for a list, a group, and anything where two readers could pick
/// different addresses. Text in quotes and in parentheses is a display name or
/// a comment and names nobody, so an address inside it does not count.
fn single_mailbox(value: &str) -> Option<String> {
    let mut plain = String::with_capacity(value.len());
    let (mut quoted, mut comment_depth) = (false, 0usize);
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted || comment_depth > 0 => {
                chars.next();
            }
            '"' if comment_depth == 0 => {
                quoted = !quoted;
                // Left behind so that `"a"b@example.com` is not read as an
                // address with its quoted half missing.
                plain.push('"');
            }
            _ if quoted => {}
            '(' => comment_depth += 1,
            ')' => comment_depth = comment_depth.checked_sub(1)?,
            // A reader that does not know comments would take this address.
            '<' | '>' | '@' if comment_depth > 0 => return None,
            _ if comment_depth > 0 => {}
            _ => plain.push(c),
        }
    }
    if quoted || comment_depth > 0 {
        return None;
    }

    let address = match plain.split_once('<') {
        Some((display, rest)) => {
            let (address, after) = rest.split_once('>')?;
            let stray = |c: char| "<>@,:;".contains(c);
            if display.contains(stray) || !after.trim().is_empty() {
                return None;
            }
            address.trim()
        }
        None => plain.trim(),
    };
    let one_address = !address.contains(|c: char| c.is_whitespace() || "\"<>,:;".contains(c));
    (one_address && pigeon_types::Address::parse(address).is_ok()).then(|| address.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from(message: &str) -> Option<String> {
        Authors::read(message.as_bytes()).ok().map(|a| a.from)
    }

    #[test]
    fn an_ordinary_from_header_names_its_address() {
        for header in [
            "From: alice@example.com",
            "from: <alice@example.com>",
            "FROM: Alice <alice@example.com>",
            "From : Alice <alice@example.com>",
            "From: A Very Long Name\r\n <alice@example.com>",
            "From: \"Example, Alice\" <alice@example.com>",
            "From: John Q. Public (Sales) <alice@example.com>",
            "From: alice@example.com (Alice)",
            "From: =?utf-8?q?Al=C3=ADce?= <alice@example.com>",
        ] {
            assert_eq!(
                from(&format!("{header}\r\nSubject: hi\r\n\r\nbody")).as_deref(),
                Some("alice@example.com"),
                "{header}"
            );
        }
    }

    #[test]
    fn a_from_header_that_could_name_somebody_else_is_not_read() {
        // Each of these was once waved through because it could not be parsed.
        for header in [
            "Subject: no author at all",
            "From: alice@example.com\r\nFrom: ceo@example.com",
            "From: alice@example.com\r\nFROM: ceo@example.com",
            "From: alice@example.com\r\nFrom : ceo@example.com",
            "From: alice@example.com, ceo@example.com",
            "From: <alice@example.com> <ceo@example.com>",
            "From: ceo@example.com <alice@example.com>",
            "From: staff: ceo@example.com;",
            "From: John (<ceo@example.com>) <alice@example.com>",
            "From: \"unterminated <alice@example.com>",
            "From: \"a\"alice@example.com",
            "From: ",
            "From: alice@example.com\r\nSender: a@example.com, b@example.com",
        ] {
            assert_eq!(from(&format!("{header}\r\n\r\nbody")), None, "{header}");
        }
        // The address in the display name is text; the one that counts is this.
        assert_eq!(
            from("From: \"<alice@example.com>\" <ceo@example.com>\r\n\r\nbody").as_deref(),
            Some("ceo@example.com")
        );
        // A line in the body that looks like a header is body.
        assert_eq!(from("Subject: hi\r\n\r\nFrom: ceo@example.com\r\n"), None);
    }

    #[test]
    fn a_sender_header_is_a_claim_too() {
        let read =
            Authors::read(b"From: alice@example.com\r\nSender: CEO <ceo@example.com>\r\n\r\nbody");
        assert_eq!(read.unwrap().sender.as_deref(), Some("ceo@example.com"));
    }

    #[test]
    fn a_message_to_many_people_is_charged_for_each() {
        let limits = Limits::new(3600, 5);
        assert!(limits.allow(1, 100), "the first message was refused");
        assert!(!limits.allow(1, 1), "a hundred recipients cost one token");
    }

    #[test]
    fn a_bucket_refills_and_bursts() {
        // A client that submits a burst on the hour and nothing else is normal.
        // A fixed window refuses exactly that while allowing twice the rate
        // across a boundary, which is why this is a bucket.
        let limits = Limits::new(3600, 5);

        for _ in 0..5 {
            assert!(limits.allow(1, 1), "the burst was refused");
        }
        assert!(!limits.allow(1, 1), "the bucket did not run out");

        // Another principal has its own bucket: the credential is the thing
        // that gets compromised, so the limit is per credential.
        assert!(limits.allow(2, 1));
    }

    #[test]
    fn a_zero_limit_is_off_rather_than_closed() {
        // Configuring nothing must not stop mail: a rate limit that defaults to
        // refusing everything is a mail server that defaults to not working.
        let limits = Limits::new(0, 0);
        for _ in 0..1000 {
            assert!(limits.allow(1, 1));
        }
    }
}
