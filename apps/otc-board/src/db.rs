//! SQLite schema and forward-only migrations (tracked in `PRAGMA user_version`).
//!
//! Nothing secret is ever written: offers and rooms are public metadata, messages are
//! stored exactly as signed after the secret-scalar scan, and rooms (with their
//! messages) are deleted once they expire.

use rusqlite::Connection;

const MIGRATIONS: &[&str] = &[
    // v1
    "
    CREATE TABLE offers (
        offer_id           TEXT PRIMARY KEY,
        maker              TEXT NOT NULL,
        side               TEXT NOT NULL,
        min_sol            INTEGER NOT NULL,
        max_sol            INTEGER NOT NULL,
        rate               INTEGER NOT NULL,
        confs              INTEGER NOT NULL,
        t1_window          INTEGER NOT NULL,
        t2_window          INTEGER NOT NULL,
        expires_at         INTEGER NOT NULL,
        signature          TEXT NOT NULL,
        created_at         INTEGER NOT NULL,
        balance_checked_at INTEGER NOT NULL
    );
    CREATE INDEX offers_maker ON offers(maker);
    CREATE INDEX offers_expires ON offers(expires_at);

    CREATE TABLE rooms (
        swap_id        TEXT PRIMARY KEY,
        offer_id       TEXT NOT NULL,
        side           TEXT NOT NULL,
        maker          TEXT NOT NULL,
        taker          TEXT NOT NULL,
        alice          TEXT NOT NULL,
        bob            TEXT NOT NULL,
        sol_lamports   INTEGER NOT NULL,
        xmr_piconeros  INTEGER NOT NULL,
        confs          INTEGER NOT NULL,
        t1_window      INTEGER NOT NULL,
        t2_window      INTEGER NOT NULL,
        created_at     INTEGER NOT NULL,
        expires_at     INTEGER NOT NULL,
        status         TEXT NOT NULL,
        escrow_pda     TEXT,
        t2_slash_start INTEGER
    );
    CREATE INDEX rooms_maker ON rooms(maker);
    CREATE INDEX rooms_taker ON rooms(taker);

    CREATE TABLE messages (
        seq         INTEGER PRIMARY KEY AUTOINCREMENT,
        swap_id     TEXT NOT NULL,
        sender      TEXT NOT NULL,
        round       INTEGER NOT NULL,
        kind        TEXT NOT NULL,
        body        TEXT NOT NULL,
        timestamp   INTEGER NOT NULL,
        signature   TEXT NOT NULL,
        received_at INTEGER NOT NULL
    );
    CREATE INDEX messages_swap ON messages(swap_id, seq);

    -- swap ids are never reusable, even after the room is deleted
    CREATE TABLE used_swap_ids (
        swap_id TEXT PRIMARY KEY,
        used_at INTEGER NOT NULL
    );

    CREATE TABLE rate_limits (
        bucket       TEXT PRIMARY KEY,
        window_start INTEGER NOT NULL,
        count        INTEGER NOT NULL
    );
    ",
];

pub const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;

pub fn open(path: &str) -> rusqlite::Result<Connection> {
    let conn = if path == ":memory:" { Connection::open_in_memory()? } else { Connection::open(path)? };
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    if path != ":memory:" {
        conn.pragma_update(None, "journal_mode", "WAL")?;
    }
    migrate(&conn)?;
    Ok(conn)
}

pub fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    let current: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(current.max(0) as usize) {
        conn.execute_batch(&format!("BEGIN; {sql}; PRAGMA user_version = {}; COMMIT;", i + 1))?;
    }
    Ok(())
}

/// Every stored text value, for audits ("did a secret ever reach the DB?").
pub fn dump_all_text(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut out = Vec::new();
    let tables: Vec<String> = {
        let mut st = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for t in tables {
        let mut st = conn.prepare(&format!("SELECT * FROM \"{t}\""))?;
        let n = st.column_count();
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            for i in 0..n {
                let v: rusqlite::types::Value = r.get(i)?;
                match v {
                    rusqlite::types::Value::Text(s) => out.push(s),
                    rusqlite::types::Value::Blob(b) => out.push(hex::encode(b)),
                    rusqlite::types::Value::Integer(n) => out.push(n.to_string()),
                    _ => {}
                }
            }
        }
    }
    Ok(out)
}
