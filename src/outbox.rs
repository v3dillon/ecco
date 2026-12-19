//! Durable idempotency reservations for correlated and keyed sends.
//!
//! Entries are retained for seven days. This is bounded, but it is longer than
//! the 24-hour maximum lifetime of a dispatcher thread.

use rusqlite::{params, OptionalExtension, TransactionBehavior};
use std::path::Path;
use std::time::Duration;

use crate::envelope::Envelope;
use crate::local;

const RETENTION_SECONDS: u64 = 7 * 24 * 60 * 60;
const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

const SQLITE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS sends (
  key TEXT PRIMARY KEY,
  envelope TEXT NOT NULL,
  created_at INTEGER NOT NULL
);";

/// Returns the saved envelope for `key`, or calls `build` outside any SQLite
/// write lock and atomically commits or adopts a concurrent winner's envelope.
pub(crate) fn reserve<F>(home: &Path, key: &str, now: u64, build: F) -> Result<Envelope, String>
where
    F: FnOnce() -> Result<Envelope, String>,
{
    let mut db = local::open_sqlite(&home.join("outbox.sqlite3"), true, LOCK_TIMEOUT)?;
    db.execute_batch(SQLITE_SCHEMA).map_err(|e| e.to_string())?;
    let cutoff = now.saturating_sub(RETENTION_SECONDS) as i64;
    let existing: Option<String> = db
        .query_row(
            "SELECT envelope FROM sends WHERE key = ?1 AND created_at >= ?2",
            params![key, cutoff],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some(raw) = existing {
        return serde_json::from_str(&raw)
            .map_err(|e| format!("invalid saved outbox envelope: {e}"));
    }

    // Build outside the SQLite write transaction so network calls never stall other senders.
    let built = build()?;
    let built_raw = serde_json::to_string(&built).map_err(|e| e.to_string())?;

    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM sends WHERE created_at < ?1", params![cutoff])
        .map_err(|e| e.to_string())?;
    let saved: Option<String> = tx
        .query_row(
            "SELECT envelope FROM sends WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let envelope = match saved {
        Some(raw) => {
            serde_json::from_str(&raw).map_err(|e| format!("invalid saved outbox envelope: {e}"))?
        }
        None => {
            tx.execute(
                "INSERT INTO sends(key,envelope,created_at) VALUES(?1,?2,?3)",
                params![key, built_raw, now as i64],
            )
            .map_err(|e| e.to_string())?;
            built
        }
    };
    tx.commit().map_err(|e| e.to_string())?;
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::Kind;
    use crate::identity::Identity;
    use crate::local::TempDir;
    use std::sync::{Arc, Barrier};

    fn envelope(ts: u64) -> Envelope {
        let id = Identity::generate("alice", "http://localhost:4200", None);
        Envelope::seal(
            "dm:test".into(),
            serde_json::json!({"text":"hello"}),
            id.addr(),
            Kind::Note,
            vec![],
            vec![],
            ts,
            &id.agent_key(),
        )
    }

    #[test]
    fn a_retry_reuses_the_saved_envelope() {
        let home = TempDir::new("outbox");
        let first = reserve(&home, "one", 100, || Ok(envelope(100))).unwrap();
        let retry = reserve(&home, "one", 105, || {
            Err("retry must not rebuild the envelope".into())
        })
        .unwrap();
        assert_eq!(first.id, retry.id);
        let other = reserve(&home, "two", 105, || Ok(envelope(105))).unwrap();
        assert_ne!(first.id, other.id);
    }

    #[test]
    fn concurrent_reservation_builds_one_envelope() {
        let home = Arc::new(TempDir::new("outbox-race"));
        let barrier = Arc::new(Barrier::new(2));
        let mut threads = Vec::new();
        for _ in 0..2 {
            let home = Arc::clone(&home);
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                reserve(&home, "same", 100, || Ok(envelope(100))).unwrap()
            }));
        }
        let first = threads.remove(0).join().unwrap();
        let second = threads.remove(0).join().unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&second).unwrap()
        );
    }
}
