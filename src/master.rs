//! Boot-time pinning and runtime verification of the single Master API key identity.

use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QuerySelect};
use tokio::sync::OnceCell;
use uuid::Uuid;

use crate::entities::{api_key, prelude::ApiKey};

const MASTER_MARKER_INDEX: &str = "idx_api_keys_master_marker";
const API_KEYS_TABLE: &str = "api_keys";

/// Reasons establishing the Master key pin at boot can fail.
#[derive(Debug)]
pub enum MasterPinError {
    /// No `api_keys` row has `is_master = true`.
    NoMaster,
    /// More than one `api_keys` row has `is_master = true`.
    Duplicates(Vec<Uuid>),
    /// Required unique index `idx_api_keys_master_marker` is absent.
    MissingConstraint,
    /// Database error during verification.
    Db(sea_orm::DbErr),
}

impl std::fmt::Display for MasterPinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoMaster => write!(
                f,
                "no key has is_master = true; restart the service so bootstrap can provision it."
            ),
            Self::Duplicates(ids) => write!(
                f,
                "{} keys have is_master = true ({}); exactly one Master key is permitted.",
                ids.len(),
                ids.iter()
                    .map(Uuid::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::MissingConstraint => write!(
                f,
                "unique index '{MASTER_MARKER_INDEX}' is missing from '{API_KEYS_TABLE}'."
            ),
            Self::Db(err) => write!(f, "database error verifying Master key: {err}"),
        }
    }
}

impl std::error::Error for MasterPinError {}

impl From<sea_orm::DbErr> for MasterPinError {
    fn from(err: sea_orm::DbErr) -> Self {
        Self::Db(err)
    }
}

/// Process-lifetime pin of the unique Master API key UUID.
#[derive(Debug, Default)]
pub struct MasterPin {
    cell: OnceCell<Uuid>,
}

impl MasterPin {
    /// Creates an unresolved [`MasterPin`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            cell: OnceCell::new(),
        }
    }

    /// Creates a [`MasterPin`] pre-populated with `id` (intended for unit tests).
    #[must_use]
    pub fn pinned_to(id: Uuid) -> Self {
        let cell = OnceCell::new();
        let _ = cell.set(id);
        Self { cell }
    }

    /// Returns the pinned Master UUID if already resolved.
    #[must_use]
    pub fn get(&self) -> Option<Uuid> {
        self.cell.get().copied()
    }

    /// Verifies single-Master invariants and pins the Master UUID at startup.
    ///
    /// # Errors
    /// Returns [`MasterPinError`] if no Master exists, duplicates exist, or the index is missing.
    pub async fn pin_at_boot(&self, db: &DatabaseConnection) -> Result<Uuid, MasterPinError> {
        let id = self.resolve_inner(db).await?;
        if !crate::db::has_index(db, API_KEYS_TABLE, MASTER_MARKER_INDEX).await? {
            return Err(MasterPinError::MissingConstraint);
        }
        let _ = self.cell.set(id);
        let pinned = self.cell.get().copied().unwrap_or(id);
        tracing::info!(master_key_id = %pinned, "Master key identity pinned.");
        Ok(pinned)
    }

    /// Resolves the Master UUID, caching it on first access.
    pub async fn resolve(&self, db: &DatabaseConnection) -> Option<Uuid> {
        if let Some(id) = self.cell.get() {
            return Some(*id);
        }
        match self.pin_at_boot(db).await {
            Ok(id) => Some(id),
            Err(err) => {
                tracing::warn!("Master key identity could not be resolved: {err}");
                None
            }
        }
    }

    async fn resolve_inner(&self, db: &DatabaseConnection) -> Result<Uuid, MasterPinError> {
        let masters: Vec<Uuid> = ApiKey::find()
            .select_only()
            .column(api_key::Column::Id)
            .filter(api_key::Column::IsMaster.eq(true))
            .into_tuple()
            .all(db)
            .await?;
        match masters.as_slice() {
            [] => Err(MasterPinError::NoMaster),
            [id] => Ok(*id),
            many => Err(MasterPinError::Duplicates(many.to_vec())),
        }
    }

    /// Verifies `key.is_master` against the pinned Master UUID, demoting tampered rows in place.
    pub async fn authenticate(&self, db: &DatabaseConnection, key: &mut api_key::Model) {
        if !key.is_master {
            return;
        }
        match self.resolve(db).await {
            Some(pinned) if pinned == key.id => {}
            Some(pinned) => {
                tracing::error!(
                    key = %key.prefix,
                    claimed_id = %key.id,
                    pinned_master = %pinned,
                    "TAMPER: key claims is_master = true but does not match pinned Master; demoting."
                );
                key.is_master = false;
            }
            None => {
                tracing::error!(
                    key = %key.prefix,
                    claimed_id = %key.id,
                    "Key claims is_master = true with no pinned Master; demoting."
                );
                key.is_master = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_to_stores_expected_uuid() {
        let id = Uuid::new_v4();
        let pin = MasterPin::pinned_to(id);
        assert_eq!(pin.get(), Some(id));
    }
}
