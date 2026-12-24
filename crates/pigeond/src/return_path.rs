//! Return paths: issuing one for a sender, and turning one back.
//!
//! Two forms, and a bounce to either comes home the same way:
//!
//! - `SRS0=` and `SRS1=`, which carry the sender inside the address and need no
//!   storage. [`pigeon_auth::Srs`] owns them.
//! - `SRSL=<token>`, for a sender too long to carry. Refusing those would turn
//!   away most mailing lists and bulk senders, whose envelope senders encode
//!   the recipient. The sender is stored, and the token is random and long
//!   enough that only somebody who was given the address knows it.

use pigeon_auth::{Day, Srs, SrsError};
use pigeon_spool::dsn::ReversalFailure;
use rusqlite::Connection;

const STORED_PREFIX: &str = "SRSL=";
const REWRITTEN_PREFIXES: [&str; 3] = ["SRS0=", "SRS1=", STORED_PREFIX];

/// How long a stored return path stays valid: the same window as an encoded one.
pub const WINDOW_SECONDS: i64 = pigeon_auth::srs::WINDOW_DAYS as i64 * 86_400;

/// 80 bits, 16 characters of Base32.
const TOKEN_CHARS: usize = 16;

/// Why no return path could be issued.
#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    #[error(transparent)]
    Srs(SrsError),
    #[error("cannot store the return path: {0}")]
    Storage(#[from] rusqlite::Error),
    #[error("the system has no randomness for a return path: {0}")]
    Randomness(getrandom::Error),
}

/// The return path to forward `sender`'s mail under.
pub async fn issue(
    srs: &Srs,
    queue: &crate::Queue,
    sender: &str,
    now: i64,
) -> Result<String, IssueError> {
    let (local, domain) = sender.rsplit_once('@').unwrap_or((sender, ""));
    match srs.forward(local, domain, day(now)) {
        Ok(encoded) => Ok(encoded),
        Err(SrsError::TooLong { .. }) => {
            let token = random_token().map_err(IssueError::Randomness)?;
            let conn = queue.conn.lock().await;
            pigeon_spool::return_path::remember(&conn, &token, sender, now)?;
            Ok(format!("{STORED_PREFIX}{token}@{}", srs.domain()))
        }
        Err(e) => Err(IssueError::Srs(e)),
    }
}

/// Whether a local part has the shape of a return path this host could issue.
pub fn is_rewritten(local: &str) -> bool {
    REWRITTEN_PREFIXES
        .iter()
        .any(|p| strip_prefix_ignoring_case(local, p).is_some())
}

/// Turn a stored return path back into the address a report goes to.
///
/// The classification is the point. A report can only be abandoned for a
/// **permanent** condition: an address that is not a return path at all, or one
/// that will never verify. A ring that cannot be read *right now* is a local
/// fault, and treating it as permanent would consume an obligation because a
/// file was briefly unreadable.
pub fn reverse(
    srs: &Srs,
    conn: &Connection,
    return_path: &str,
    now: i64,
) -> Result<String, (ReversalFailure, String)> {
    let (local, domain) = return_path.rsplit_once('@').unwrap_or((return_path, ""));

    // Mail this host's own users submitted carries their address unrewritten:
    // this host is where it started, so there is nothing to reverse.
    if !is_rewritten(local) && !domain.is_empty() && !domain.eq_ignore_ascii_case(srs.domain()) {
        return Ok(return_path.to_string());
    }

    if let Some(token) = strip_prefix_ignoring_case(local, STORED_PREFIX) {
        // Folded because a mail server that changes the case of what it was
        // given still means the same token.
        let token = token.to_ascii_uppercase();
        return match pigeon_spool::return_path::recall(conn, &token, WINDOW_SECONDS, now) {
            Ok(Some(sender)) => Ok(sender),
            Ok(None) => Err((
                ReversalFailure::Permanent,
                "the return path is unknown or expired".into(),
            )),
            Err(e) => Err((ReversalFailure::Local, e.to_string())),
        };
    }

    match srs.reverse(local, day(now)) {
        Ok(reversed) => Ok(reversed.address),

        // Nothing about waiting produces a recipient from these. Expired is
        // among them because time only moves further away from the window.
        Err(
            e @ (SrsError::NotRewritten
            | SrsError::Malformed(_)
            | SrsError::BadTag
            | SrsError::Expired { .. }),
        ) => Err((ReversalFailure::Permanent, e.to_string())),

        // These are all about *this host* rather than about the address. A
        // future-dated one means the clock jumped backwards here; the ring
        // cases mean the file is unreadable or has no eligible key.
        Err(e) => Err((ReversalFailure::Local, e.to_string())),
    }
}

fn day(now: i64) -> Day {
    Day(u32::try_from(now / 86_400).unwrap_or(0))
}

fn strip_prefix_ignoring_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &s[prefix.len()..])
}

/// One Base32 character per random byte: the top bits are discarded, which
/// keeps every character equally likely.
fn random_token() -> Result<String, getrandom::Error> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bytes = [0u8; TOKEN_CHARS];
    getrandom::fill(&mut bytes)?;
    Ok(bytes
        .iter()
        .map(|b| ALPHABET[usize::from(b & 0x1f)] as char)
        .collect())
}
