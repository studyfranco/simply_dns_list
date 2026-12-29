//! Ordered database migrations executed on startup.

use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr};

mod credential_data;
mod m20261124_000001_initial_schema;
mod m20261125_000002_exclusion_schedule;
mod m20261126_000003_protected_credentials;
mod m20261126_000004_exclusion_allow_empty;
mod m20261202_000005_exclusion_sources;
mod m20261229_000006_normalize_sqlite_timestamps;
mod runner;

use runner::Migration;

fn migrations<C: ConnectionTrait>() -> [(&'static str, Box<dyn Migration<C>>); 6] {
    [
        (
            "m20261124_000001_initial_schema",
            Box::new(m20261124_000001_initial_schema::Migration),
        ),
        (
            "m20261125_000002_exclusion_schedule",
            Box::new(m20261125_000002_exclusion_schedule::Migration),
        ),
        (
            "m20261126_000003_protected_credentials",
            Box::new(m20261126_000003_protected_credentials::Migration),
        ),
        (
            "m20261126_000004_exclusion_allow_empty",
            Box::new(m20261126_000004_exclusion_allow_empty::Migration),
        ),
        (
            "m20261202_000005_exclusion_sources",
            Box::new(m20261202_000005_exclusion_sources::Migration),
        ),
        (
            "m20261229_000006_normalize_sqlite_timestamps",
            Box::new(m20261229_000006_normalize_sqlite_timestamps::Migration),
        ),
    ]
}

/// Applies all pending database migrations.
///
/// # Errors
/// Returns [`DbErr`] if schema inspection, DDL execution, or history recording fails.
pub async fn run(db: &DatabaseConnection) -> Result<(), DbErr> {
    runner::run(db).await
}

pub use credential_data::protect_stored_credentials;

pub(crate) use runner::has_index;
