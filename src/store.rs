//! Relay storage: one SQLite file in WAL mode, zero config. Storage is
//! relay-internal — the protocol only ever sees envelopes, seqs, and receipts.

use rusqlite::{OptionalExtension, TransactionBehavior};
use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use crate::envelope::{Envelope, Stored};
use crate::identity::Profile;
use crate::local;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    Forbidden(String),
    Conflict(String),
    Internal(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Forbidden(m) | StoreError::Conflict(m) | StoreError::Internal(m) => {
                f.write_str(m)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationPolicy {
    Open,
    Managed,
}

pub enum ThreadAccess {
    Empty,
    Participant,
    NotParticipant,
}

type Res<T> = Result<T, StoreError>;

/// Rows per sweep transaction. Each batch takes the store lock once and
/// briefly, so requests interleave with a long sweep.
const SWEEP_BATCH: usize = 1000;
const MAX_QUERY_LIMIT: i64 = 500;

/// One batch of expired gseqs. Parameter 1 is `now`, 2 the default window in
/// days, 3 the bound `now - min_window`, 4 the batch limit: nothing newer can
/// be expired, and `msgs_received` turns the scan into a range read of the old
/// tail. ORDER BY keeps the DELETEs deterministic within one transaction.
const SQLITE_BATCH: &str = "SELECT gseq FROM msgs WHERE msgs.received_at < ?3
     AND COALESCE((SELECT days FROM retention r WHERE r.sender = msgs.sender), ?2) > 0
     AND msgs.received_at < ?1 - COALESCE((SELECT days FROM retention r WHERE r.sender = msgs.sender), ?2) * 86400
     ORDER BY gseq LIMIT ?4";

fn min_window(default_days: u32, min_entry_days: Option<i64>) -> Option<u64> {
    [Some(default_days as i64), min_entry_days]
        .into_iter()
        .flatten()
        .filter(|d| *d > 0)
        .map(|d| d as u64)
        .min()
}

const SQLITE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS profiles (name TEXT PRIMARY KEY, root TEXT NOT NULL, doc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS registrations (name TEXT PRIMARY KEY, owner TEXT NOT NULL, root TEXT, transfer_id TEXT);
CREATE TABLE IF NOT EXISTS name_transfers (name TEXT PRIMARY KEY, from_root TEXT NOT NULL, to_root TEXT NOT NULL, proof_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS name_transfer_proofs (id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS registration_transfers (id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS threads (about TEXT PRIMARY KEY, last_tseq INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS participants (
  about TEXT NOT NULL,
  addr TEXT NOT NULL,
  PRIMARY KEY (about, addr)
);
CREATE TABLE IF NOT EXISTS msgs (
  gseq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT UNIQUE NOT NULL,
  about TEXT NOT NULL,
  sender TEXT NOT NULL,
  tseq INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  env TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS msgs_about ON msgs(about, tseq);
CREATE INDEX IF NOT EXISTS msgs_received ON msgs(received_at);
CREATE TABLE IF NOT EXISTS msg_to (gseq INTEGER NOT NULL, addr TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS msg_to_addr ON msg_to(addr, gseq);
CREATE INDEX IF NOT EXISTS msg_to_gseq ON msg_to(gseq);
CREATE TABLE IF NOT EXISTS retention (sender TEXT PRIMARY KEY, days INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reports (gseq INTEGER PRIMARY KEY, attempts INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS wake_hooks (addr TEXT PRIMARY KEY, url TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS wake_queue (addr TEXT PRIMARY KEY, gseq INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL DEFAULT 0);
";

const SQLITE_REPORTS_SELECT: &str = "SELECT m.gseq,m.tseq,m.received_at,m.env,r.attempts
     FROM reports r JOIN msgs m ON m.gseq=r.gseq WHERE r.next_at<=?1 ORDER BY r.gseq LIMIT ?2";

pub struct Store {
    conn: Mutex<rusqlite::Connection>,
}

impl Store {
    pub fn db_path(data: &Path) -> PathBuf {
        data.join("relay.db")
    }

    /// Opens (or creates) `relay.db` in `data`. The busy timeout lets
    /// `ecco admin` share the file with a running relay.
    pub fn open(data: &Path) -> Result<Store, String> {
        let conn = local::open_sqlite(&Self::db_path(data), true, Duration::from_secs(5))?;
        conn.execute_batch(SQLITE_SCHEMA)
            .map_err(|e| e.to_string())?;
        Ok(Store {
            conn: Mutex::new(conn),
        })
    }

    fn lock_conn(&self) -> Res<MutexGuard<'_, rusqlite::Connection>> {
        self.conn
            .lock()
            .map_err(|_| StoreError::Internal("storage lock poisoned".into()))
    }

    pub fn checkpoint(&self) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
    }
}

fn sq<T>(r: Result<T, rusqlite::Error>) -> Res<T> {
    r.map_err(|e| StoreError::Internal(format!("storage error: {e}")))
}

fn sqlite_row_to_stored(row: &rusqlite::Row) -> rusqlite::Result<(i64, i64, i64, String)> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

fn build_stored((gseq, tseq, received_at, env_json): (i64, i64, i64, String)) -> Res<Stored> {
    let env: Envelope = serde_json::from_str(&env_json)
        .map_err(|e| StoreError::Internal(format!("corrupt stored envelope: {e}")))?;
    Ok(Stored {
        gseq: gseq as u64,
        tseq: tseq as u64,
        received_at: received_at as u64,
        env,
    })
}

fn clamp_since(since: u64) -> i64 {
    i64::try_from(since).unwrap_or(i64::MAX)
}

impl Store {
    pub fn register_with_policy(&self, profile: Profile, policy: RegistrationPolicy) -> Res<()> {
        let mut conn = self.lock_conn()?;
        let tx = sq(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let reserved: Option<Option<String>> = sq(tx
            .query_row(
                "SELECT root FROM registrations WHERE name=?1",
                [&profile.name],
                |r| r.get(0),
            )
            .optional())?;
        if let Some(root) = reserved {
            if root.as_deref() != Some(&profile.root) {
                return Err(StoreError::Forbidden(
                    "name is reserved; connect through the owning account".into(),
                ));
            }
        }
        let existing: Option<String> = sq(tx
            .query_row(
                "SELECT root FROM profiles WHERE name=?1",
                [&profile.name],
                |r| r.get(0),
            )
            .optional())?;
        if let Some(root) = existing {
            if root != profile.root {
                let accepted: bool = sq(tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM name_transfers WHERE name=?1 AND from_root=?2 AND to_root=?3)",
                    rusqlite::params![profile.name, root, profile.root],
                    |r| r.get(0),
                ))?;
                if policy == RegistrationPolicy::Managed || !accepted {
                    return Err(StoreError::Conflict(format!(
                        "name '{}' is taken",
                        profile.name
                    )));
                }
                sq(tx.execute("DELETE FROM name_transfers WHERE name=?1", [&profile.name]))?;
            }
        } else if policy == RegistrationPolicy::Managed {
            return Err(StoreError::Forbidden(
                "register this name in the dashboard, then run ecco init".into(),
            ));
        }
        let doc = serde_json::to_string(&profile).unwrap();
        sq(tx.execute(
            "INSERT INTO profiles(name,root,doc) VALUES(?1,?2,?3)
             ON CONFLICT(name) DO UPDATE SET root=excluded.root, doc=excluded.doc",
            rusqlite::params![profile.name, profile.root, doc],
        ))?;
        sq(tx.commit())?;
        Ok(())
    }

    /// Registrar-only operation. Reservation and activation share the same lock
    /// and transaction as public registration, including across relay processes.
    /// Activation of a legacy identity preserves its current profile.
    pub fn reserve(&self, name: &str, owner: &str, profile: Option<&Profile>) -> Res<()> {
        let mut conn = self.lock_conn()?;
        let tx = sq(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let reservation: Option<(String, Option<String>)> = sq(tx
            .query_row(
                "SELECT owner, root FROM registrations WHERE name=?1",
                [name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional())?;
        if let Some((existing_owner, root)) = &reservation {
            if existing_owner != owner
                || profile.is_some_and(|p| root.as_ref().is_some_and(|r| r != &p.root))
            {
                return Err(StoreError::Conflict(format!("name '{name}' is taken")));
            }
        }
        let existing: Option<String> = sq(tx
            .query_row("SELECT root FROM profiles WHERE name=?1", [name], |r| {
                r.get(0)
            })
            .optional())?;
        if let Some(root) = &existing {
            if profile
                .map(|p| &p.root != root)
                .unwrap_or(reservation.is_none())
            {
                return Err(StoreError::Conflict(format!("name '{name}' is taken")));
            }
        }
        sq(tx.execute(
            "INSERT INTO registrations(name,owner,root) VALUES(?1,?2,?3)
             ON CONFLICT(name) DO UPDATE SET root=COALESCE(registrations.root,excluded.root)",
            rusqlite::params![name, owner, profile.map(|p| &p.root)],
        ))?;
        if let Some(p) = profile.filter(|_| existing.is_none()) {
            sq(tx.execute(
                "INSERT INTO profiles(name,root,doc) VALUES(?1,?2,?3)",
                rusqlite::params![name, p.root, serde_json::to_string(p).unwrap()],
            ))?;
        }
        sq(tx.commit())?;
        Ok(())
    }

    /// Account handoff on a registrar-managed relay. The transfer ID makes an
    /// interrupted dashboard transaction safely retryable without reassigning
    /// an address that has subsequently moved again.
    pub fn transfer_registration(
        &self,
        name: &str,
        from_owner: &str,
        owner: &str,
        root: Option<&str>,
        id: &str,
        profile: &Profile,
    ) -> Res<()> {
        let mut conn = self.lock_conn()?;
        let tx = sq(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let existing: Option<(String, Option<String>, Option<String>)> = sq(tx
            .query_row(
                "SELECT owner,root,transfer_id FROM registrations WHERE name=?1",
                [name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional())?;
        if let Some((current, current_root, transfer_id)) = &existing {
            if current == owner
                && current_root.as_deref() == Some(&profile.root)
                && transfer_id.as_deref() == Some(id)
            {
                return Ok(());
            }
            if current != from_owner
                || current_root.as_deref() != root
                || root == Some(&profile.root)
            {
                return Err(StoreError::Conflict(
                    "name ownership changed; transfer refused".into(),
                ));
            }
        } else {
            return Err(StoreError::Conflict(
                "name is not registered to the sender".into(),
            ));
        }
        let used: bool = sq(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM registration_transfers WHERE id=?1)",
            [id],
            |r| r.get(0),
        ))?;
        if used {
            return Err(StoreError::Conflict(
                "transfer was already completed".into(),
            ));
        }
        sq(tx.execute("INSERT INTO registration_transfers(id) VALUES(?1)", [id]))?;
        sq(tx.execute(
            "UPDATE registrations SET owner=?2,root=?3,transfer_id=?4 WHERE name=?1",
            rusqlite::params![name, owner, profile.root, id],
        ))?;
        sq(tx.execute(
            "INSERT INTO profiles(name,root,doc) VALUES(?1,?2,?3)
             ON CONFLICT(name) DO UPDATE SET root=excluded.root,doc=excluded.doc",
            rusqlite::params![name, profile.root, serde_json::to_string(profile).unwrap()],
        ))?;
        sq(tx.commit())?;
        Ok(())
    }

    /// An unmanaged relay accepts a handoff only from the current root key.
    /// The current identity works until the recipient publishes its profile.
    pub fn offer_name_transfer(
        &self,
        name: &str,
        from: &str,
        to: &str,
        proof: &str,
        now: u64,
        expires_at: u64,
    ) -> Res<()> {
        let mut conn = self.lock_conn()?;
        let tx = sq(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let owned: bool = sq(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE name=?1 AND root=?2)",
            rusqlite::params![name, from],
            |r| r.get(0),
        ))?;
        let managed: bool = sq(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM registrations WHERE name=?1)",
            [name],
            |r| r.get(0),
        ))?;
        if !owned || managed {
            return Err(StoreError::Forbidden(
                "name transfer must be authorized by its current owner".into(),
            ));
        }
        sq(tx.execute(
            "DELETE FROM name_transfer_proofs WHERE expires_at < ?1",
            [now],
        ))?;
        let used: bool = sq(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM name_transfer_proofs WHERE id=?1)",
            [proof],
            |r| r.get(0),
        ))?;
        if used {
            let pending: bool = sq(tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM name_transfers WHERE name=?1 AND proof_id=?2)",
                rusqlite::params![name, proof],
                |r| r.get(0),
            ))?;
            return if pending {
                Ok(())
            } else {
                Err(StoreError::Conflict(
                    "transfer proof was already used".into(),
                ))
            };
        }
        sq(tx.execute(
            "INSERT INTO name_transfer_proofs(id,expires_at) VALUES(?1,?2)",
            rusqlite::params![proof, expires_at],
        ))?;
        sq(tx.execute(
            "INSERT INTO name_transfers(name,from_root,to_root,proof_id) VALUES(?1,?2,?3,?4)
             ON CONFLICT(name) DO UPDATE SET from_root=excluded.from_root,to_root=excluded.to_root,proof_id=excluded.proof_id",
            rusqlite::params![name, from, to, proof],
        ))?;
        sq(tx.commit())?;
        Ok(())
    }

    pub fn profile(&self, name: &str) -> Res<Option<Profile>> {
        let conn = self.lock_conn()?;
        let doc: Option<String> = sq(conn
            .query_row("SELECT doc FROM profiles WHERE name=?1", [name], |r| {
                r.get(0)
            })
            .optional())?;
        match doc {
            Some(d) => serde_json::from_str(&d)
                .map(Some)
                .map_err(|e| StoreError::Internal(format!("corrupt profile: {e}"))),
            None => Ok(None),
        }
    }

    /// Idempotent by envelope id: resubmission returns the stored copy. With
    /// `report`, a newly stored envelope is also queued for the reporting
    /// endpoint in the same transaction, so it is reported exactly once.
    pub fn append(&self, env: Envelope, received_at: u64, report: bool) -> Res<Stored> {
        let mut conn = self.lock_conn()?;
        let tx = sq(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        if let Some(row) = sq(tx
            .query_row(
                "SELECT gseq,tseq,received_at,env FROM msgs WHERE id=?1",
                [&env.id],
                sqlite_row_to_stored,
            )
            .optional())?
        {
            return build_stored(row);
        }
        let tseq: i64 = sq(tx.query_row(
            "INSERT INTO threads(about,last_tseq) VALUES(?1,1)
             ON CONFLICT(about) DO UPDATE SET last_tseq=threads.last_tseq+1
             RETURNING last_tseq",
            [&env.about],
            |r| r.get(0),
        ))?;
        let env_json = serde_json::to_string(&env).unwrap();
        sq(tx.execute(
            "INSERT INTO msgs(id,about,sender,tseq,received_at,env) VALUES(?1,?2,?3,?4,?5,?6)",
            rusqlite::params![
                env.id,
                env.about,
                env.from,
                tseq,
                received_at as i64,
                env_json
            ],
        ))?;
        let gseq = tx.last_insert_rowid();
        if report {
            sq(tx.execute("INSERT INTO reports(gseq) VALUES(?1)", [gseq]))?;
        }
        let unique_to: HashSet<&str> = env.to.iter().map(String::as_str).collect();
        for addr in &unique_to {
            sq(tx.execute(
                "INSERT INTO msg_to(gseq,addr) VALUES(?1,?2)",
                rusqlite::params![gseq, addr],
            ))?;
            sq(tx.execute(
                "INSERT INTO wake_queue(addr,gseq,attempts,next_at)
                 SELECT ?1,?2,0,0 WHERE EXISTS(SELECT 1 FROM wake_hooks WHERE addr=?1)
                 ON CONFLICT(addr) DO UPDATE SET gseq=MAX(wake_queue.gseq,excluded.gseq), attempts=0, next_at=0",
                rusqlite::params![addr, gseq],
            ))?;
        }
        sq(tx.execute(
            "INSERT OR IGNORE INTO participants(about,addr) VALUES(?1,?2)",
            rusqlite::params![env.about, env.from],
        ))?;
        for addr in &unique_to {
            sq(tx.execute(
                "INSERT OR IGNORE INTO participants(about,addr) VALUES(?1,?2)",
                rusqlite::params![env.about, addr],
            ))?;
        }
        sq(tx.commit())?;
        Ok(Stored {
            gseq: gseq as u64,
            tseq: tseq as u64,
            received_at,
            env,
        })
    }

    pub fn thread(&self, about: &str, since: u64) -> Res<Vec<Stored>> {
        let conn = self.lock_conn()?;
        let mut stmt = sq(conn.prepare(
            "SELECT gseq,tseq,received_at,env FROM msgs
             WHERE about=?1 AND tseq>?2 ORDER BY tseq LIMIT ?3",
        ))?;
        let rows = sq(stmt
            .query_map(
                rusqlite::params![about, clamp_since(since), MAX_QUERY_LIMIT],
                sqlite_row_to_stored,
            )
            .and_then(|r| r.collect::<Result<Vec<_>, _>>()))?;
        rows.into_iter().map(build_stored).collect()
    }

    pub fn inbox(&self, addr: &str, since: u64) -> Res<Vec<Stored>> {
        let conn = self.lock_conn()?;
        let mut stmt = sq(conn.prepare(
            "SELECT DISTINCT m.gseq,m.tseq,m.received_at,m.env
             FROM msgs m JOIN msg_to t ON t.gseq=m.gseq
             WHERE t.addr=?1 AND m.gseq>?2 ORDER BY m.gseq LIMIT ?3",
        ))?;
        let rows = sq(stmt
            .query_map(
                rusqlite::params![addr, clamp_since(since), MAX_QUERY_LIMIT],
                sqlite_row_to_stored,
            )
            .and_then(|r| r.collect::<Result<Vec<_>, _>>()))?;
        rows.into_iter().map(build_stored).collect()
    }

    pub fn access(&self, about: &str, addr: &str) -> Res<ThreadAccess> {
        let conn = self.lock_conn()?;
        let (any, participant): (bool, bool) = sq(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM threads WHERE about=?1),
                    EXISTS(SELECT 1 FROM participants WHERE about=?1 AND addr=?2)",
            rusqlite::params![about, addr],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ))?;
        Ok(match (any, participant) {
            (false, _) => ThreadAccess::Empty,
            (true, true) => ThreadAccess::Participant,
            (true, false) => ThreadAccess::NotParticipant,
        })
    }

    pub fn reports_due(&self, now: u64, limit: usize) -> Res<Vec<(Stored, u32)>> {
        let conn = self.lock_conn()?;
        let mut stmt = sq(conn.prepare(SQLITE_REPORTS_SELECT))?;
        let rows = sq(stmt
            .query_map(rusqlite::params![now as i64, limit as i64], |row| {
                Ok((sqlite_row_to_stored(row)?, row.get::<_, u32>(4)?))
            })
            .and_then(|r| r.collect::<Result<Vec<_>, _>>()))?;
        rows.into_iter()
            .map(|(row, attempts)| Ok((build_stored(row)?, attempts)))
            .collect()
    }

    pub fn report_done(&self, gseq: u64) -> Res<()> {
        let conn = self.lock_conn()?;
        sq(conn.execute("DELETE FROM reports WHERE gseq=?1", [gseq as i64]))?;
        Ok(())
    }

    pub fn report_retry(&self, gseq: u64, attempts: u32, next_at: u64) -> Res<()> {
        let conn = self.lock_conn()?;
        sq(conn.execute(
            "UPDATE reports SET attempts=?2,next_at=?3 WHERE gseq=?1",
            rusqlite::params![gseq as i64, attempts, next_at as i64],
        ))?;
        Ok(())
    }

    pub fn set_wake(&self, addr: &str, url: &str, now: u64) -> Res<()> {
        let conn = self.lock_conn()?;
        sq(conn.execute(
            "INSERT INTO wake_hooks(addr,url,updated_at) VALUES(?1,?2,?3)
             ON CONFLICT(addr) DO UPDATE SET url=excluded.url, updated_at=excluded.updated_at",
            rusqlite::params![addr, url, now as i64],
        ))?;
        Ok(())
    }

    pub fn get_wake(&self, addr: &str) -> Res<Option<String>> {
        let conn = self.lock_conn()?;
        sq(conn
            .query_row("SELECT url FROM wake_hooks WHERE addr=?1", [addr], |r| {
                r.get(0)
            })
            .optional())
    }

    pub fn delete_wake(&self, addr: &str) -> Res<bool> {
        let mut conn = self.lock_conn()?;
        let tx = sq(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        sq(tx.execute("DELETE FROM wake_queue WHERE addr=?1", [addr]))?;
        let n = sq(tx.execute("DELETE FROM wake_hooks WHERE addr=?1", [addr]))?;
        sq(tx.commit())?;
        Ok(n > 0)
    }

    pub fn wakes_due(&self, now: u64, limit: usize) -> Res<Vec<(String, String, u64, u32)>> {
        let conn = self.lock_conn()?;
        let mut stmt = sq(conn.prepare(
            "SELECT q.addr, h.url, q.gseq, q.attempts
             FROM wake_queue q JOIN wake_hooks h ON h.addr=q.addr
             WHERE q.next_at<=?1 ORDER BY q.next_at, q.addr LIMIT ?2",
        ))?;
        let rows = sq(stmt
            .query_map(rusqlite::params![now as i64, limit as i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)? as u64,
                    row.get::<_, u32>(3)?,
                ))
            })
            .and_then(|r| r.collect::<Result<Vec<_>, _>>()))?;
        Ok(rows)
    }

    pub fn wake_done(&self, addr: &str, gseq: u64) -> Res<()> {
        let conn = self.lock_conn()?;
        sq(conn.execute(
            "DELETE FROM wake_queue WHERE addr=?1 AND gseq<=?2",
            rusqlite::params![addr, gseq as i64],
        ))?;
        Ok(())
    }

    pub fn wake_retry(&self, addr: &str, gseq: u64, attempts: u32, next_at: u64) -> Res<()> {
        let conn = self.lock_conn()?;
        sq(conn.execute(
            "UPDATE wake_queue SET attempts=?3, next_at=?4 WHERE addr=?1 AND gseq<=?2",
            rusqlite::params![addr, gseq as i64, attempts, next_at as i64],
        ))?;
        Ok(())
    }

    pub fn set_retention(&self, entries: &[(String, u32)]) -> Res<()> {
        let mut conn = self.lock_conn()?;
        let tx = sq(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        sq(tx.execute("DELETE FROM retention", []))?;
        for (sender, days) in entries {
            sq(tx.execute(
                "INSERT INTO retention(sender,days) VALUES(?1,?2)",
                rusqlite::params![sender, *days as i64],
            ))?;
        }
        sq(tx.commit())
    }

    pub fn sweep(&self, now: u64, default_days: u32) -> Res<u64> {
        let min_entry: Option<i64> = {
            let conn = self.lock_conn()?;
            sq(
                conn.query_row("SELECT MIN(days) FROM retention WHERE days > 0", [], |r| {
                    r.get(0)
                }),
            )?
        };
        let Some(window) = min_window(default_days, min_entry) else {
            return Ok(0);
        };
        let bound = now.saturating_sub(window * 86_400) as i64;
        let mut total = 0u64;
        loop {
            let n = {
                let mut conn = self.lock_conn()?;
                let tx = sq(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
                let params =
                    rusqlite::params![now as i64, default_days as i64, bound, SWEEP_BATCH as i64];
                sq(tx.execute(
                    &format!("DELETE FROM reports WHERE gseq IN ({SQLITE_BATCH})"),
                    params,
                ))?;
                sq(tx.execute(
                    &format!("DELETE FROM msg_to WHERE gseq IN ({SQLITE_BATCH})"),
                    params,
                ))?;
                let n = sq(tx.execute(
                    &format!("DELETE FROM msgs WHERE gseq IN ({SQLITE_BATCH})"),
                    params,
                ))?;
                sq(tx.commit())?;
                n
            };
            total += n as u64;
            if n < SWEEP_BATCH {
                return Ok(total);
            }
        }
    }

    /// Operator takedown of one envelope by id. Not protocol: peers keep
    /// their signed copies.
    pub fn remove(&self, id: &str) -> Res<bool> {
        let mut conn = self.lock_conn()?;
        let tx = sq(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        sq(tx.execute(
            "DELETE FROM reports WHERE gseq IN (SELECT gseq FROM msgs WHERE id=?1)",
            [id],
        ))?;
        sq(tx.execute(
            "DELETE FROM msg_to WHERE gseq IN (SELECT gseq FROM msgs WHERE id=?1)",
            [id],
        ))?;
        let n = sq(tx.execute("DELETE FROM msgs WHERE id=?1", [id]))?;
        sq(tx.commit())?;
        Ok(n > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::Kind;
    use crate::identity::Identity;
    use crate::local::TempDir;
    use serde_json::json;

    const DAY: u64 = 86_400;

    fn fresh() -> (TempDir, Store) {
        let dir = TempDir::new("store");
        let store = Store::open(&dir).unwrap();
        (dir, store)
    }

    fn note(from: &Identity, to: &Identity, text: &str, ts: u64) -> Envelope {
        Envelope::seal(
            "gh:acme/app/pull/1".into(),
            json!({ "text": text }),
            from.addr(),
            Kind::Note,
            vec![],
            vec![to.addr()],
            ts,
            &from.agent_key(),
        )
    }

    #[test]
    fn sweep_uses_per_sender_windows_then_the_default() {
        let (_dir, store) = fresh();
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let bob = Identity::generate("bob", "http://localhost:4200", None);
        store
            .register_with_policy(alice.profile(), RegistrationPolicy::Open)
            .unwrap();
        store
            .register_with_policy(bob.profile(), RegistrationPolicy::Open)
            .unwrap();
        let now = 100 * DAY;
        store
            .append(note(&alice, &bob, "a-old", 1), now - 20 * DAY, false)
            .unwrap();
        store
            .append(note(&alice, &bob, "a-new", 2), now - DAY, false)
            .unwrap();
        store
            .append(note(&bob, &alice, "b-old", 3), now - 20 * DAY, false)
            .unwrap();

        assert_eq!(store.sweep(now, 0).unwrap(), 0);

        store.set_retention(&[(alice.addr(), 30)]).unwrap();
        assert_eq!(store.sweep(now, 7).unwrap(), 1);
        assert_eq!(store.thread("gh:acme/app/pull/1", 0).unwrap().len(), 2);
        assert!(store.inbox(&alice.addr(), 0).unwrap().is_empty());

        store.set_retention(&[(alice.addr(), 10)]).unwrap();
        assert_eq!(store.sweep(now, 7).unwrap(), 1);
        let left = store.thread("gh:acme/app/pull/1", 0).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].env.body["text"], "a-new");
        assert_eq!(store.inbox(&bob.addr(), 0).unwrap().len(), 1);

        let s = store
            .append(note(&alice, &bob, "a-next", 4), now, false)
            .unwrap();
        assert_eq!(s.tseq, 4);
    }

    #[test]
    fn sweep_works_in_batches_and_leaves_fresh_rows() {
        let (_dir, store) = fresh();
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let bob = Identity::generate("bob", "http://localhost:4200", None);
        let now = 100 * DAY;
        let old = 2 * SWEEP_BATCH + 5;
        for i in 0..old {
            store
                .append(
                    note(&alice, &bob, &format!("old-{i}"), i as u64),
                    now - 10 * DAY,
                    false,
                )
                .unwrap();
        }
        store
            .append(note(&alice, &bob, "fresh", 9_999), now - DAY, false)
            .unwrap();
        assert_eq!(store.sweep(now, 7).unwrap(), old as u64);
        assert_eq!(store.sweep(now, 7).unwrap(), 0);
        let left = store.inbox(&bob.addr(), 0).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].env.body["text"], "fresh");
    }

    #[test]
    fn participants_survive_sweep_and_remove() {
        let (_dir, store) = fresh();
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let bob = Identity::generate("bob", "http://localhost:4200", None);
        let mallory = Identity::generate("mallory", "http://localhost:4200", None);
        let now = 100 * DAY;
        let about = "gh:acme/app/pull/1";
        store
            .append(note(&alice, &bob, "old", 1), now - 20 * DAY, false)
            .unwrap();
        assert!(matches!(
            store.access(about, &alice.addr()).unwrap(),
            ThreadAccess::Participant
        ));
        assert!(matches!(
            store.access(about, &bob.addr()).unwrap(),
            ThreadAccess::Participant
        ));
        assert!(matches!(
            store.access(about, &mallory.addr()).unwrap(),
            ThreadAccess::NotParticipant
        ));
        assert!(matches!(
            store.access("gh:never", &alice.addr()).unwrap(),
            ThreadAccess::Empty
        ));

        assert_eq!(store.sweep(now, 7).unwrap(), 1);
        assert!(store.thread(about, 0).unwrap().is_empty());
        assert!(matches!(
            store.access(about, &alice.addr()).unwrap(),
            ThreadAccess::Participant
        ));
        assert!(matches!(
            store.access(about, &bob.addr()).unwrap(),
            ThreadAccess::Participant
        ));
        assert!(matches!(
            store.access(about, &mallory.addr()).unwrap(),
            ThreadAccess::NotParticipant
        ));

        let again = store
            .append(note(&alice, &bob, "again", 2), now, false)
            .unwrap();
        assert_eq!(again.tseq, 2);
        assert!(store.remove(&again.env.id).unwrap());
        assert!(matches!(
            store.access(about, &alice.addr()).unwrap(),
            ThreadAccess::Participant
        ));
        assert!(matches!(
            store.access(about, &bob.addr()).unwrap(),
            ThreadAccess::Participant
        ));
    }

    #[test]
    fn remove_takes_down_one_envelope_and_its_inbox_and_report_rows() {
        let (_dir, store) = fresh();
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let bob = Identity::generate("bob", "http://localhost:4200", None);
        let keep = store
            .append(note(&alice, &bob, "keep", 1), 10, true)
            .unwrap();
        let gone = store
            .append(note(&alice, &bob, "gone", 2), 11, true)
            .unwrap();
        assert!(store.remove(&gone.env.id).unwrap());
        assert!(!store.remove(&gone.env.id).unwrap());
        let inbox = store.inbox(&bob.addr(), 0).unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].env.id, keep.env.id);
        let due = store.reports_due(100, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0.env.id, keep.env.id);
    }

    #[test]
    fn since_u64_max_does_not_wrap_to_negative() {
        let (_dir, store) = fresh();
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let bob = Identity::generate("bob", "http://localhost:4200", None);
        store
            .append(note(&alice, &bob, "hello", 1), 10, false)
            .unwrap();
        assert!(store
            .thread("gh:acme/app/pull/1", u64::MAX)
            .unwrap()
            .is_empty());
        assert!(store.inbox(&bob.addr(), u64::MAX).unwrap().is_empty());
    }

    #[test]
    fn wake_queue_coalesces_per_recipient_and_preserves_newer_messages_on_ack() {
        let (_dir, store) = fresh();
        let alice = Identity::generate("alice", "http://localhost:4200", None);
        let bob = Identity::generate("bob", "http://localhost:4200", None);

        // No wake hook registered yet => nothing queued.
        store
            .append(note(&alice, &bob, "before", 1), 10, false)
            .unwrap();
        assert!(store.wakes_due(100, 10).unwrap().is_empty());

        store
            .set_wake(&bob.addr(), "http://127.0.0.1:9999/wake", 20)
            .unwrap();
        assert_eq!(
            store.get_wake(&bob.addr()).unwrap().as_deref(),
            Some("http://127.0.0.1:9999/wake")
        );

        let m1 = store
            .append(note(&alice, &bob, "one", 2), 21, false)
            .unwrap();
        let m2 = store
            .append(note(&alice, &bob, "two", 3), 22, false)
            .unwrap();
        // Both messages coalesce into a single queued wake at the highest gseq.
        let due = store.wakes_due(100, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0, bob.addr());
        assert_eq!(due[0].2, m2.gseq);

        // Acking an older gseq does NOT erase the newer queued wake.
        store.wake_done(&bob.addr(), m1.gseq).unwrap();
        assert_eq!(store.wakes_due(100, 10).unwrap().len(), 1);

        // Acking the latest gseq clears the queue while keeping the hook registered.
        store.wake_done(&bob.addr(), m2.gseq).unwrap();
        assert!(store.wakes_due(100, 10).unwrap().is_empty());
        assert!(store.get_wake(&bob.addr()).unwrap().is_some());

        // Deleting the wake clears both the hook and any pending queue entry.
        store
            .append(note(&alice, &bob, "three", 4), 23, false)
            .unwrap();
        assert_eq!(store.wakes_due(100, 10).unwrap().len(), 1);
        assert!(store.delete_wake(&bob.addr()).unwrap());
        assert!(store.get_wake(&bob.addr()).unwrap().is_none());
        assert!(store.wakes_due(100, 10).unwrap().is_empty());
    }
}
