//! Normalize legacy SQLite `DATETIME` text rows to upstream `sea-orm` 2.0.4 (`with-time`) format.
//!
//! Upstream `sea-orm` 2.0.4 binds whole-second `time::PrimitiveDateTime` values in SQLite as
//! `"YYYY-MM-DD HH:MM:SS.0"` and trims trailing fractional zeros (e.g. `.100` -> `.1`). Legacy rows
//! written without `.0` or with padded zeros can break lexicographical comparisons and covering
//! index scans. This migration normalizes all `DATETIME` columns in SQLite only and is a no-op
//! on PostgreSQL and MySQL.

use sea_orm::{
    ConnectionTrait, DbBackend, DbErr, ExprTrait,
    sea_query::{BinOper, Expr, Func, IntoIden, IntoTableRef, LikeExpr, Query},
};

use crate::entities::{
    api_key, api_key_permission, audit_log, exclusion_entry, exclusion_group, exclusion_snapshot,
    exclusion_source, exclusion_source_snapshot, export_endpoint, list_group, list_source,
    source_snapshot, sync_log,
};

use super::runner::{Migration as MigrationStep, SchemaManager};

pub(super) struct Migration;

async fn normalize_column<C, T, Col>(
    manager: &SchemaManager<'_, C>,
    table: T,
    col: Col,
) -> Result<(), DbErr>
where
    C: ConnectionTrait,
    T: IntoTableRef + Copy + Send,
    Col: IntoIden + Copy + Send,
{
    // 1. Append `.0` to legacy 19-char whole-second timestamps without a decimal point.
    let add_dot_zero = Query::update()
        .table(table)
        .value(
            col,
            Expr::col(col).binary(BinOper::Custom("||"), Expr::val(".0")),
        )
        .and_where(Expr::col(col).is_not_null())
        .and_where(Expr::expr(Func::char_length(Expr::col(col))).eq(19))
        .and_where(Expr::col(col).like(LikeExpr::new("____-__-__ __:__:__")))
        .and_where(Expr::col(col).not_like(LikeExpr::new("%.%")))
        .to_owned();
    manager.execute(add_dot_zero).await?;

    // 2. Strip trailing fractional zeros to match upstream `sea-orm` 2.0.4 SQLite formatting
    //    (e.g. `.100` -> `.1`, `.123400` -> `.1234`, `.000` -> `.`).
    //    Guard that everything after the dot (1-indexed pos 21) is ASCII digits so legacy rows
    //    with a timezone offset (e.g. `.000+00:00` or `.123-05:00`) are never corrupted.
    let trim_zeros = Query::update()
        .table(table)
        .value(
            col,
            Func::cust("RTRIM").args([Expr::col(col), Expr::val("0")]),
        )
        .and_where(Expr::col(col).is_not_null())
        .and_where(Expr::col(col).like(LikeExpr::new("____-__-__ __:__:__.%0")))
        .and_where(Expr::col(col).not_like(LikeExpr::new("____-__-__ __:__:__.0")))
        .and_where(
            Expr::expr(Func::cust("SUBSTR").args([Expr::col(col), Expr::val(21)]))
                .binary(BinOper::Custom("NOT GLOB"), Expr::val("*[^0-9]*")),
        )
        .to_owned();
    manager.execute(trim_zeros).await?;

    // 3. Ensure `.0` remains if step 2 trimmed an all-zero fraction (`.000` -> `.` -> `.0`).
    let restore_dot_zero = Query::update()
        .table(table)
        .value(
            col,
            Expr::col(col).binary(BinOper::Custom("||"), Expr::val("0")),
        )
        .and_where(Expr::col(col).is_not_null())
        .and_where(Expr::col(col).like(LikeExpr::new("____-__-__ __:__:__.")))
        .to_owned();
    manager.execute(restore_dot_zero).await
}

async fn normalize_access_and_log_timestamps<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    normalize_column(manager, api_key::Entity, api_key::Column::CreatedAt).await?;
    normalize_column(manager, api_key::Entity, api_key::Column::UpdatedAt).await?;
    normalize_column(
        manager,
        api_key_permission::Entity,
        api_key_permission::Column::CreatedAt,
    )
    .await?;
    normalize_column(manager, audit_log::Entity, audit_log::Column::CreatedAt).await?;
    normalize_column(
        manager,
        export_endpoint::Entity,
        export_endpoint::Column::CreatedAt,
    )
    .await?;
    normalize_column(
        manager,
        export_endpoint::Entity,
        export_endpoint::Column::UpdatedAt,
    )
    .await?;
    normalize_column(manager, sync_log::Entity, sync_log::Column::CreatedAt).await
}

async fn normalize_list_and_exclusion_timestamps<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    normalize_column(
        manager,
        exclusion_entry::Entity,
        exclusion_entry::Column::CreatedAt,
    )
    .await?;
    normalize_column(
        manager,
        exclusion_group::Entity,
        exclusion_group::Column::LastSyncedAt,
    )
    .await?;
    normalize_column(
        manager,
        exclusion_group::Entity,
        exclusion_group::Column::NextRefreshAt,
    )
    .await?;
    normalize_column(
        manager,
        exclusion_group::Entity,
        exclusion_group::Column::CreatedAt,
    )
    .await?;
    normalize_column(
        manager,
        exclusion_group::Entity,
        exclusion_group::Column::UpdatedAt,
    )
    .await?;
    normalize_column(
        manager,
        exclusion_snapshot::Entity,
        exclusion_snapshot::Column::CapturedAt,
    )
    .await?;
    normalize_column(
        manager,
        exclusion_source::Entity,
        exclusion_source::Column::LastSyncedAt,
    )
    .await?;
    normalize_column(
        manager,
        exclusion_source::Entity,
        exclusion_source::Column::CreatedAt,
    )
    .await?;
    normalize_column(
        manager,
        exclusion_source::Entity,
        exclusion_source::Column::UpdatedAt,
    )
    .await?;
    normalize_column(
        manager,
        exclusion_source_snapshot::Entity,
        exclusion_source_snapshot::Column::UpdatedAt,
    )
    .await?;
    normalize_column(
        manager,
        list_group::Entity,
        list_group::Column::LastRefreshedAt,
    )
    .await?;
    normalize_column(
        manager,
        list_group::Entity,
        list_group::Column::NextRefreshAt,
    )
    .await?;
    normalize_column(manager, list_group::Entity, list_group::Column::CreatedAt).await?;
    normalize_column(manager, list_group::Entity, list_group::Column::UpdatedAt).await?;
    normalize_column(
        manager,
        list_source::Entity,
        list_source::Column::LastSyncedAt,
    )
    .await?;
    normalize_column(manager, list_source::Entity, list_source::Column::CreatedAt).await?;
    normalize_column(manager, list_source::Entity, list_source::Column::UpdatedAt).await?;
    normalize_column(
        manager,
        source_snapshot::Entity,
        source_snapshot::Column::CapturedAt,
    )
    .await
}

async fn normalize_all_sqlite_timestamps<C: ConnectionTrait>(
    manager: &SchemaManager<'_, C>,
) -> Result<(), DbErr> {
    if manager.get_database_backend() != DbBackend::Sqlite {
        return Ok(());
    }

    normalize_access_and_log_timestamps(manager).await?;
    normalize_list_and_exclusion_timestamps(manager).await
}

#[async_trait::async_trait]
impl<C: ConnectionTrait> MigrationStep<C> for Migration {
    async fn up(&self, manager: &SchemaManager<'_, C>) -> Result<(), DbErr> {
        normalize_all_sqlite_timestamps(manager).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{Database, EntityTrait, Set};
    use time::{Date, Month, PrimitiveDateTime, Time};
    use uuid::Uuid;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn make_dt(nanos: u32) -> Result<PrimitiveDateTime, time::error::ComponentRange> {
        Ok(PrimitiveDateTime::new(
            Date::from_calendar_date(2026, Month::November, 22)?,
            Time::from_hms_nano(1, 2, 3, nanos)?,
        ))
    }

    async fn fetch_group_row(
        db: &sea_orm::DatabaseConnection,
        id: Uuid,
    ) -> TestResult<(Option<String>, Option<String>, String, String)> {
        let stmt = Query::select()
            .columns([
                list_group::Column::LastRefreshedAt,
                list_group::Column::NextRefreshAt,
                list_group::Column::CreatedAt,
                list_group::Column::UpdatedAt,
            ])
            .from(list_group::Entity)
            .and_where(Expr::col(list_group::Column::Id).eq(id))
            .to_owned();
        let row = db.query_one(&stmt).await?.ok_or("missing group row")?;
        Ok((
            row.try_get_by_index::<Option<String>>(0)?,
            row.try_get_by_index::<Option<String>>(1)?,
            row.try_get_by_index::<String>(2)?,
            row.try_get_by_index::<String>(3)?,
        ))
    }

    async fn insert_raw_group(
        db: &sea_orm::DatabaseConnection,
        id: Uuid,
        name: &str,
        last_refreshed_at: Option<&str>,
        next_refresh_at: Option<&str>,
        created_at: &str,
        updated_at: &str,
    ) -> TestResult {
        let stmt = Query::insert()
            .into_table(list_group::Entity)
            .columns([
                list_group::Column::Id,
                list_group::Column::Name,
                list_group::Column::RefreshIntervalSeconds,
                list_group::Column::IsActive,
                list_group::Column::LastRefreshedAt,
                list_group::Column::NextRefreshAt,
                list_group::Column::CachedExactCount,
                list_group::Column::CachedWildcardCount,
                list_group::Column::CreatedAt,
                list_group::Column::UpdatedAt,
            ])
            .values_panic([
                id.into(),
                name.into(),
                3600_i32.into(),
                true.into(),
                last_refreshed_at.into(),
                next_refresh_at.into(),
                0_i64.into(),
                0_i64.into(),
                created_at.into(),
                updated_at.into(),
            ])
            .to_owned();
        db.execute(&stmt).await?;
        Ok(())
    }

    #[tokio::test]
    async fn normalizes_sqlite_timestamps_idempotently_and_matches_sea_orm() -> TestResult {
        let db = Database::connect("sqlite::memory:").await?;
        crate::migration::run(&db).await?;

        // Probe how upstream sea-orm 2.0.4 (`with-time`) actually serializes PrimitiveDateTime.
        let id_orm = Uuid::new_v4();
        list_group::Entity::insert(list_group::ActiveModel {
            id: Set(id_orm),
            name: Set("orm-probe".to_owned()),
            description: Set(None),
            refresh_interval_seconds: Set(3600),
            is_active: Set(true),
            last_refreshed_at: Set(Some(make_dt(100_000_000)?)),
            next_refresh_at: Set(Some(make_dt(123_400_000)?)),
            cached_exact_count: Set(0),
            cached_wildcard_count: Set(0),
            created_at: Set(make_dt(0)?),
            updated_at: Set(make_dt(123_456_789)?),
        })
        .exec(&db)
        .await?;
        let (orm_last, orm_next, orm_created, orm_updated) = fetch_group_row(&db, id_orm).await?;
        assert_eq!(orm_created, "2026-11-22 01:02:03.0");
        assert_eq!(orm_last.as_deref(), Some("2026-11-22 01:02:03.1"));
        assert_eq!(orm_next.as_deref(), Some("2026-11-22 01:02:03.1234"));
        assert_eq!(orm_updated, "2026-11-22 01:02:03.123456789");

        // Insert legacy rows with missing `.0`, padded trailing zeros, all-zero fraction, and NULL.
        let id_legacy_null = Uuid::new_v4();
        insert_raw_group(
            &db,
            id_legacy_null,
            "legacy-null",
            None,
            Some("2026-11-22 01:02:03.000"),
            "2026-11-22 01:02:03",
            "2026-11-22 01:02:03.100",
        )
        .await?;

        let id_legacy_frac = Uuid::new_v4();
        insert_raw_group(
            &db,
            id_legacy_frac,
            "legacy-frac",
            Some("2026-11-22 01:02:03.123400"),
            Some("2026-11-22 01:02:03.0"),
            "2026-11-22 01:02:03.0",
            "2026-11-22 01:02:03.123456789",
        )
        .await?;

        // Non-canonical offset/RFC3339 strings must remain untouched.
        let id_non_canonical = Uuid::new_v4();
        insert_raw_group(
            &db,
            id_non_canonical,
            "non-canonical",
            Some("2026-11-22 01:02:03.000+00:00"),
            Some("2026-11-22 01:02:03.123-05:00"),
            "2026-11-22T01:02:03Z",
            "not-a-timestamp",
        )
        .await?;

        // Run twice to prove idempotency.
        let manager = SchemaManager::new(&db);
        Migration.up(&manager).await?;
        Migration.up(&manager).await?;

        assert_eq!(
            fetch_group_row(&db, id_legacy_null).await?,
            (
                None,
                Some("2026-11-22 01:02:03.0".to_owned()),
                orm_created.clone(),
                "2026-11-22 01:02:03.1".to_owned(),
            )
        );
        assert_eq!(
            fetch_group_row(&db, id_legacy_frac).await?,
            (
                Some("2026-11-22 01:02:03.1234".to_owned()),
                Some("2026-11-22 01:02:03.0".to_owned()),
                "2026-11-22 01:02:03.0".to_owned(),
                orm_updated,
            )
        );
        assert_eq!(
            fetch_group_row(&db, id_non_canonical).await?,
            (
                Some("2026-11-22 01:02:03.000+00:00".to_owned()),
                Some("2026-11-22 01:02:03.123-05:00".to_owned()),
                "2026-11-22T01:02:03Z".to_owned(),
                "not-a-timestamp".to_owned(),
            )
        );
        Ok(())
    }
}
