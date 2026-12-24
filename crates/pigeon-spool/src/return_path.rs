//! Senders whose return path does not fit in an address.
//!
//! The rows behind the token form of a return path. Issuing and reversing the
//! address itself is the daemon's; this is only the store.

use rusqlite::{Connection, OptionalExtension};

/// Remember which sender a token stands for.
pub fn remember(conn: &Connection, token: &str, sender: &str, now: i64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO stored_return_path(token, sender, issued_at) VALUES(?1, ?2, ?3)",
        rusqlite::params![token, sender, now],
    )
    .map(|_| ())
}

/// The sender a token stands for, unless it is older than `window_seconds`.
pub fn recall(
    conn: &Connection,
    token: &str,
    window_seconds: i64,
    now: i64,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT sender FROM stored_return_path WHERE token = ?1 AND issued_at >= ?2",
        rusqlite::params![token, now - window_seconds],
        |r| r.get(0),
    )
    .optional()
}

/// Forget tokens that are past their window. Returns how many went.
pub fn forget_expired(conn: &Connection, window_seconds: i64, now: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "DELETE FROM stored_return_path WHERE issued_at < ?1",
        [now - window_seconds],
    )
}
