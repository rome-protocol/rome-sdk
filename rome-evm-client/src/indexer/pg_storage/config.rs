use {
    crate::{error::ProgramResult, indexer::pg_storage::PgPool},
    diesel::{connection::SimpleConnection, r2d2::ConnectionManager, PgConnection},
    jsonrpsee_core::Serialize,
    r2d2::{CustomizeConnection, Pool},
    serde::Deserialize,
    std::time,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PgPoolConfig {
    database_url: String,
    max_connections: Option<u32>,
    connection_timeout_sec: Option<u64>,
    /// Server-side ceiling on how long ONE query may run. `0` disables it.
    /// See `SetStatementTimeout` for why this exists.
    statement_timeout_sec: Option<u64>,
}

const DEFAULT_MAX_CONNECTIONS: u32 = 32;
const DEFAULT_MAX_TIMEOUT_SEC: u64 = 60;
/// A safety bound, not a tuning knob — high enough that no legitimate query
/// observed in practice reaches it (a wide `eth_getLogs` is ~2s warm and ~30s on a
/// cold cache), low enough that an abandoned one stops costing. Tighten per chain
/// once there is data; do not lower this blindly, some clients (monitoring,
/// oracles) legitimately request 10,000-block ranges.
const DEFAULT_STATEMENT_TIMEOUT_SEC: u64 = 60;

/// Applies `statement_timeout` once per connection, when r2d2 establishes it.
///
/// Nothing else bounds a query's runtime: there is no `statement_timeout` in this
/// crate or the proxy, and none is assumed at the database level. So a
/// query whose client has already given up runs to completion, holding a
/// connection, a blocking thread, and its buffer/I-O traffic the whole time. That
/// amplifies a retrying client into an outage: a client that times out at a fixed
/// interval (e.g. 10s) and re-issues the identical 10k-block range every ~10s
/// keeps piling up queries that are never allowed to finish.
///
/// Cancelling the Rust side cannot fix this, which is why "cancel on client
/// disconnect" is the wrong shape: dropping a future does not stop a
/// `spawn_blocking` thread, and even if it did, the POSTGRES BACKEND keeps
/// executing. Only the server can stop the server.
///
/// Verified against a managed Postgres instance: settable
/// per-session by the app role; fires as SQLSTATE **57014** `canceling statement
/// due to statement timeout`; a fast query under the same bound is unaffected; the
/// backend does **not** linger; and the connection stays usable afterwards, which
/// is what makes it safe to return to the pool.
#[derive(Debug)]
struct SetStatementTimeout {
    millis: u64,
}

impl CustomizeConnection<PgConnection, diesel::r2d2::Error> for SetStatementTimeout {
    fn on_acquire(&self, conn: &mut PgConnection) -> Result<(), diesel::r2d2::Error> {
        conn.batch_execute(&format!("SET statement_timeout = {}", self.millis))
            .map_err(diesel::r2d2::Error::QueryError)
    }
}

impl PgPoolConfig {
    /// Build a config straight from a connection URL (default pool sizing). Used
    /// by the storage round-trip tests, which point at a throwaway Postgres.
    #[cfg(test)]
    pub fn from_url(database_url: &str) -> Self {
        Self {
            database_url: database_url.to_string(),
            max_connections: None,
            connection_timeout_sec: None,
            statement_timeout_sec: None,
        }
    }

    /// Smaller pool for tests that each build their own database: r2d2 opens every
    /// connection of a pool up front, so three parallel tests at the default 32 (four with
    /// the one that holds two databases) leave a stock `max_connections=100` server with
    /// no room, and the pool inits wait out their 60 s timeout.
    #[cfg(test)]
    pub fn with_max_connections(mut self, n: u32) -> Self {
        self.max_connections = Some(n);
        self
    }

    /// Same, with an explicit statement timeout, so the bound itself is testable
    /// without waiting out the production default.
    #[cfg(test)]
    pub fn from_url_with_statement_timeout(database_url: &str, statement_timeout_sec: u64) -> Self {
        Self {
            statement_timeout_sec: Some(statement_timeout_sec),
            ..Self::from_url(database_url)
        }
    }

    pub fn init(&self) -> ProgramResult<PgPool> {
        let manager = ConnectionManager::<PgConnection>::new(self.database_url.clone());
        let mut builder = Pool::builder()
            .max_size(self.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS))
            .connection_timeout(time::Duration::new(
                self.connection_timeout_sec
                    .unwrap_or(DEFAULT_MAX_TIMEOUT_SEC),
                0,
            ));

        // 0 is Postgres' own "disabled" value — honour it as an explicit opt-out
        // rather than silently substituting the default.
        let statement_timeout_sec = self
            .statement_timeout_sec
            .unwrap_or(DEFAULT_STATEMENT_TIMEOUT_SEC);
        if statement_timeout_sec > 0 {
            builder = builder.connection_customizer(Box::new(SetStatementTimeout {
                millis: statement_timeout_sec.saturating_mul(1_000),
            }));
        }

        Ok(builder.build(manager)?)
    }
}

#[cfg(test)]
mod statement_timeout_tests {
    use {super::*, diesel::RunQueryDsl};

    fn url_or_skip() -> Option<String> {
        std::env::var("HERCULES_TEST_DATABASE_URL").ok()
    }

    /// Three properties in one test, because the bound is only useful if all three
    /// hold: it stops a runaway query, it does NOT touch a fast one, and it leaves
    /// the connection reusable (otherwise every timeout would poison a pool slot).
    #[test]
    fn statement_timeout_bounds_a_runaway_query_without_breaking_anything_else() {
        let Some(url) = url_or_skip() else {
            eprintln!("SKIP statement_timeout test: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let pool = PgPoolConfig::from_url_with_statement_timeout(&url, 1)
            .init()
            .expect("init pool");
        let mut conn = pool.get().expect("checkout");

        let err = diesel::sql_query("SELECT pg_sleep(5)")
            .execute(&mut conn)
            .expect_err("a 5s query under a 1s statement_timeout must be cancelled");
        let msg = err.to_string();
        assert!(
            msg.contains("statement timeout") || msg.contains("canceling statement"),
            "expected a statement-timeout cancellation, got: {msg}"
        );

        // Same connection, immediately after: a timeout must not poison the slot.
        diesel::sql_query("SELECT 1")
            .execute(&mut conn)
            .expect("connection must stay usable after a statement timeout");

        // And the bound must not fire on ordinary work.
        diesel::sql_query("SELECT pg_sleep(0.05)")
            .execute(&mut conn)
            .expect("a fast query must be unaffected by the bound");
    }

    /// Every deployed config predates this field — the proxy's template does not
    /// even set `connection_timeout_sec` — so a missing key must deserialize to
    /// `None`, not fail service startup. Needs no database.
    #[test]
    fn config_without_statement_timeout_still_deserializes() {
        let cfg: PgPoolConfig = serde_json::from_str(
            r#"{"database_url":"postgres://u:p@h/db","max_connections":16}"#,
        )
        .expect("a config omitting statement_timeout_sec must still parse");
        assert!(
            cfg.statement_timeout_sec.is_none(),
            "absent key must be None so init() applies the default bound"
        );
        assert!(
            cfg.connection_timeout_sec.is_none(),
            "sanity: the proxy's real config omits this one too"
        );
    }

    /// `0` is Postgres' own "no limit", so it has to mean opt-out rather than
    /// "instantly cancel everything".
    #[test]
    fn zero_disables_the_bound() {
        let Some(url) = url_or_skip() else {
            eprintln!("SKIP statement_timeout opt-out test: HERCULES_TEST_DATABASE_URL unset");
            return;
        };
        let pool = PgPoolConfig::from_url_with_statement_timeout(&url, 0)
            .init()
            .expect("init pool");
        let mut conn = pool.get().expect("checkout");
        let timeout: String = diesel::dsl::sql::<diesel::sql_types::Text>("SHOW statement_timeout")
            .get_result(&mut conn)
            .expect("read statement_timeout");
        assert_eq!(
            timeout, "0",
            "statement_timeout_sec = 0 must leave the server default (disabled), got {timeout}"
        );
    }
}
