//! Database connection pool initialization, SQLite session pragmas, and schema checks.

use std::str::FromStr;
use std::time::Duration;

use sea_orm::sqlx::ConnectOptions as _;
use sea_orm::sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
};
use sea_orm::{
    ConnectOptions, Database, DatabaseConnection, DbBackend, DbErr, SqlxSqliteConnector, Value,
};
use time::{PrimitiveDateTime, macros::format_description};

use crate::error::AppError;

/// Busy-wait timeout on SQLite lock contention (`5000` ms).
pub const SQLITE_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Maximum SQLite pool connections (`1` concurrent writer).
pub const SQLITE_MAX_CONNECTIONS: u32 = 1;

/// Opens a `SeaORM` [`DatabaseConnection`] across SQLite, PostgreSQL, or MySQL.
///
/// For `sqlite:` URLs, configures WAL mode and session `PRAGMA`s declaratively via
/// [`SqliteConnectOptions`] and pins `max_connections = 1`.
///
/// # Errors
/// Returns [`DbErr`] if URL parsing, parent directory creation, or pool initialization fails.
pub async fn connect(db_url: &str) -> Result<DatabaseConnection, DbErr> {
    let mut opt = ConnectOptions::new(db_url.to_owned());
    opt.sqlx_logging(false);

    if !db_url.starts_with("sqlite:") {
        return Database::connect(opt).await;
    }

    let connect_options = SqliteConnectOptions::from_str(db_url)
        .map_err(|e| DbErr::Conn(sea_orm::RuntimeErr::Internal(e.to_string())))?
        .disable_statement_logging()
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(Duration::from_millis(SQLITE_BUSY_TIMEOUT_MS))
        .pragma("temp_store", "MEMORY")
        .pragma("mmap_size", "268435456")
        .pragma("cache_size", "-64000")
        .analysis_limit(1000)
        .optimize_on_close(true, Some(1000));

    let filename = connect_options.get_filename();
    if filename.as_os_str() != ":memory:"
        && !filename.as_os_str().is_empty()
        && let Some(parent) = filename.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| DbErr::Conn(sea_orm::RuntimeErr::Internal(e.to_string())))?;
    }

    let pool = SqlitePoolOptions::new()
        .max_connections(SQLITE_MAX_CONNECTIONS)
        .connect_with(connect_options)
        .await
        .map_err(|e| DbErr::Conn(sea_orm::RuntimeErr::Internal(e.to_string())))?;

    Ok(SqlxSqliteConnector::from_sqlx_sqlite_pool(pool))
}

/// Applies all pending database migrations.
///
/// # Errors
/// Returns [`DbErr`] if running migrations fails.
pub async fn run_migrations(db: &DatabaseConnection) -> Result<(), DbErr> {
    tracing::info!("Running database migrations...");
    crate::migration::run(db).await
}

/// Checks whether `index` exists on `table` using `sea-schema` probes (zero raw SQL).
///
/// # Errors
/// Returns [`DbErr`] if schema inspection fails.
pub async fn has_index(db: &DatabaseConnection, table: &str, index: &str) -> Result<bool, DbErr> {
    crate::migration::has_index(db, table, index).await
}

/// Formats a [`PrimitiveDateTime`] bound for SQLite lexical `DATETIME` comparisons while keeping
/// native `PrimitiveDateTime` bind values on PostgreSQL and MySQL.
///
/// # Errors
/// Returns [`AppError::Internal`] if formatting fails.
pub fn timestamp_bound(
    backend: DbBackend,
    value: PrimitiveDateTime,
    is_upper_bound: bool,
) -> Result<Value, AppError> {
    if backend != DbBackend::Sqlite {
        return Ok(value.into());
    }
    let fmt = if is_upper_bound {
        format_description!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:9]")
    } else if value.nanosecond() == 0 {
        format_description!("[year]-[month]-[day] [hour]:[minute]:[second]")
    } else {
        format_description!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond]")
    };
    value
        .format(fmt)
        .map(Value::from)
        .map_err(|_| AppError::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn file_backed_sqlite_uses_one_connection_and_configured_pragmas() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("subdirectory/dns.sqlite");
        let db = connect(&format!("sqlite://{}", path.display())).await?;
        assert_eq!(
            db.get_sqlite_connection_pool()
                .options()
                .get_max_connections(),
            SQLITE_MAX_CONNECTIONS
        );
        assert_eq!(
            sqlite_pragma::<String>(&db, "pragma_journal_mode", "journal_mode").await?,
            "wal"
        );
        for (table, column, expected) in [
            ("pragma_foreign_keys", "foreign_keys", 1),
            ("pragma_synchronous", "synchronous", 1),
            ("pragma_temp_store", "temp_store", 2),
            ("pragma_cache_size", "cache_size", -64_000),
            ("pragma_analysis_limit", "analysis_limit", 1_000),
            ("pragma_busy_timeout", "timeout", 5_000),
        ] {
            assert_eq!(
                sqlite_pragma::<i64>(&db, table, column).await?,
                expected,
                "{table}"
            );
        }
        Ok(())
    }

    async fn sqlite_pragma<T: sea_orm::TryGetable>(
        db: &DatabaseConnection,
        table: &str,
        column: &str,
    ) -> TestResult<T> {
        use sea_orm::ConnectionTrait;
        use sea_orm::sea_query::{Alias, Query};
        let query = Query::select()
            .column(Alias::new(column))
            .from(Alias::new(table))
            .take();
        Ok(db
            .query_one(&query)
            .await?
            .ok_or("PRAGMA row")?
            .try_get("", column)?)
    }

    #[tokio::test]
    async fn sqlite_enforces_foreign_keys() -> TestResult {
        use crate::entities::{api_key_permission, prelude::ApiKeyPermission};
        use sea_orm::{EntityTrait, Set, SqlErr};
        use uuid::Uuid;

        let db = connect("sqlite::memory:").await?;
        run_migrations(&db).await?;
        let orphan = api_key_permission::ActiveModel {
            id: Set(Uuid::new_v4()),
            api_key_id: Set(Uuid::new_v4()),
            list_group_id: Set(Uuid::new_v4()),
            can_manage_sources: Set(true),
            can_export: Set(true),
            created_at: Set(crate::timestamps::now_utc()),
        };
        let err = ApiKeyPermission::insert(orphan)
            .exec(&db)
            .await
            .expect_err("orphan grant rejected");
        assert!(matches!(
            err.sql_err(),
            Some(SqlErr::ForeignKeyConstraintViolation(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn migrates_idempotently_and_verifies_master_marker_index() -> TestResult {
        let db = connect("sqlite::memory:").await?;
        run_migrations(&db).await?;
        run_migrations(&db).await?;

        assert!(has_index(&db, "api_keys", "idx_api_keys_master_marker").await?);
        assert!(!has_index(&db, "api_keys", "nonexistent_idx").await?);
        Ok(())
    }
}
