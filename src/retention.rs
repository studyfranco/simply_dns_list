//! Background retention worker purging expired `sync_logs` and `audit_logs` rows.

use std::time::Duration;

use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use time::{OffsetDateTime, PrimitiveDateTime};
use uuid::Uuid;

use crate::config::MAX_LOG_RETENTION_DAYS;
use crate::db::timestamp_bound;
use crate::entities::{audit_log, prelude::AuditLog, prelude::SyncLog, sync_log};
use crate::error::AppError;
use crate::state::AppState;

const RETENTION_BATCH_SIZE: u64 = 500;

/// Deletes `sync_logs` rows older than `retention_days` in bounded batches (`0` disables purging).
///
/// # Errors
/// Returns [`AppError`] on invalid retention settings or database failure.
pub async fn purge_expired_sync_logs(
    db: &DatabaseConnection,
    retention_days: i64,
) -> Result<u64, AppError> {
    purge_expired::<SyncLog>(
        db,
        retention_days,
        sync_log::Column::Id,
        sync_log::Column::CreatedAt,
    )
    .await
}

/// Deletes `audit_logs` rows older than `retention_days` in bounded batches (`0` disables purging).
///
/// # Errors
/// Returns [`AppError`] on invalid retention settings or database failure.
pub async fn purge_expired_audit_logs(
    db: &DatabaseConnection,
    retention_days: i64,
) -> Result<u64, AppError> {
    purge_expired::<AuditLog>(
        db,
        retention_days,
        audit_log::Column::Id,
        audit_log::Column::CreatedAt,
    )
    .await
}

fn cutoff(days: i64, now: OffsetDateTime) -> Result<PrimitiveDateTime, AppError> {
    if !(1..=MAX_LOG_RETENTION_DAYS).contains(&days) {
        return Err(AppError::InvalidInput(
            "Log retention is outside the supported range".to_owned(),
        ));
    }
    let cutoff = now.checked_sub(time::Duration::days(days)).ok_or_else(|| {
        AppError::InvalidInput(
            "Log retention cutoff is outside the supported date range".to_owned(),
        )
    })?;
    Ok(PrimitiveDateTime::new(cutoff.date(), cutoff.time()))
}

async fn purge_expired<E: EntityTrait>(
    db: &DatabaseConnection,
    days: i64,
    id: E::Column,
    created_at: E::Column,
) -> Result<u64, AppError> {
    if days == 0 {
        return Ok(0);
    }
    let bound = timestamp_bound(
        db.get_database_backend(),
        cutoff(days, OffsetDateTime::now_utc())?,
        false,
    )?;
    let mut removed = 0_u64;
    loop {
        let ids = E::find()
            .select_only()
            .column(id)
            .filter(created_at.lt(bound.clone()))
            .order_by_asc(created_at)
            .limit(RETENTION_BATCH_SIZE)
            .into_tuple::<Uuid>()
            .all(db)
            .await?;
        if ids.is_empty() {
            return Ok(removed);
        }
        let result = E::delete_many()
            .filter(id.is_in(ids))
            .filter(created_at.lt(bound.clone()))
            .exec(db)
            .await?;
        removed = removed.saturating_add(result.rows_affected);
        tokio::task::yield_now().await;
    }
}

/// Spawns the background log-retention sweep task.
#[must_use]
pub fn spawn_retention_worker(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let sync_days = state.config.sync_log_retention_days;
        let audit_days = state.config.audit_log_retention_days;
        if sync_days <= 0 && audit_days <= 0 {
            tracing::info!(
                "Log retention disabled (SYNC_LOG_RETENTION_DAYS=0, AUDIT_LOG_RETENTION_DAYS=0)."
            );
            return;
        }
        let mut ticker = tokio::time::interval(Duration::from_secs(
            state.config.retention_sweep_seconds.clamp(1, 86_400),
        ));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            match purge_expired_sync_logs(&state.db, sync_days).await {
                Ok(0) => {
                    tracing::debug!(table = "sync_logs", "Log retention sweep removed no rows");
                }
                Ok(purged) => {
                    tracing::info!(table = "sync_logs", purged, "Log retention sweep complete");
                }
                Err(err) => tracing::error!("sync_logs retention purge failed: {err}"),
            }
            match purge_expired_audit_logs(&state.db, audit_days).await {
                Ok(0) => {
                    tracing::debug!(table = "audit_logs", "Log retention sweep removed no rows");
                }
                Ok(purged) => {
                    tracing::info!(table = "audit_logs", purged, "Log retention sweep complete");
                }
                Err(err) => tracing::error!("audit_logs retention purge failed: {err}"),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::{ActiveModelTrait, ActiveValue::Set};

    #[tokio::test]
    async fn purges_rows_older_than_window_and_respects_zero_disable()
    -> Result<(), Box<dyn std::error::Error>> {
        let db = crate::db::connect("sqlite::memory:").await?;
        crate::db::run_migrations(&db).await?;

        let now = time::OffsetDateTime::now_utc();
        let old = now - time::Duration::days(45);
        let recent = now - time::Duration::days(5);

        for ts in [old, recent] {
            let prim = time::PrimitiveDateTime::new(ts.date(), ts.time());
            sync_log::ActiveModel {
                id: Set(Uuid::new_v4()),
                group_id: Set(None),
                source_id: Set(None),
                exclusion_group_id: Set(None),
                trigger_type: Set("SCHEDULER".to_owned()),
                target_name: Set("test".to_owned()),
                status: Set("SUCCESS".to_owned()),
                detected_format: Set(Some("DOMAINS".to_owned())),
                exact_domains_count: Set(1),
                wildcard_domains_count: Set(0),
                total_domains_count: Set(1),
                skipped_lines_count: Set(0),
                duration_ms: Set(10),
                error_message: Set(None),
                created_at: Set(prim),
            }
            .insert(&db)
            .await?;
        }

        assert_eq!(purge_expired_sync_logs(&db, 0).await?, 0);
        assert_eq!(purge_expired_sync_logs(&db, 30).await?, 1);
        assert_eq!(SyncLog::find().all(&db).await?.len(), 1);
        Ok(())
    }

    #[test]
    fn checked_cutoff_rejects_calendar_underflow() {
        let earliest = PrimitiveDateTime::MIN.assume_utc();
        assert!(cutoff(1, earliest).is_err());
        assert!(cutoff(i64::MAX, OffsetDateTime::now_utc()).is_err());
    }
}
