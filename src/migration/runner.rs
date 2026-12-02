//! In-repo forward migration runtime and schema inspection via `SeaORM` and `sea-schema`.

use std::collections::HashSet;

use sea_orm::sea_query::{Alias, Expr, Func, IndexCreateStatement, Query, SelectStatement};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DbBackend, DbErr, EntityTrait, ExprTrait, Schema, Set,
    SqliteTransactionMode, StatementBuilder, TransactionOptions, TransactionTrait,
};
use sea_schema::probe::{Has, SchemaProbe};
use time::OffsetDateTime;

use super::migrations;

mod history {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "seaql_migrations")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub version: String,
        pub applied_at: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub(super) struct SchemaManager<'a, C>(&'a C);

impl<'a, C: ConnectionTrait> SchemaManager<'a, C> {
    pub(super) fn new(db: &'a C) -> Self {
        Self(db)
    }

    pub(super) fn get_database_backend(&self) -> DbBackend {
        self.0.get_database_backend()
    }

    pub(super) async fn execute(&self, statement: impl StatementBuilder) -> Result<(), DbErr> {
        self.0.execute(&statement).await.map(|_| ())
    }

    pub(super) async fn create_index(
        &self,
        table: &str,
        statement: IndexCreateStatement,
    ) -> Result<(), DbErr> {
        let name = statement
            .get_index_spec()
            .get_name()
            .ok_or_else(|| DbErr::Custom("Migration index must have a name".to_owned()))?;
        if !self.has_index(table, name).await? {
            self.execute(statement).await?;
        }
        Ok(())
    }

    async fn probe(
        &self,
        check: impl FnOnce(DbBackend) -> Result<SelectStatement, DbErr>,
        column: Has,
    ) -> Result<bool, DbErr> {
        let statement = check(self.get_database_backend())?;
        self.0
            .query_one(&statement)
            .await?
            .ok_or_else(|| DbErr::Custom("Schema probe returned no result".to_owned()))?
            .try_get("", sea_orm::Iden::unquoted(&column))
    }

    pub(super) async fn has_table(&self, table: &str) -> Result<bool, DbErr> {
        self.probe(
            |backend| match backend {
                DbBackend::Sqlite => Ok(sea_schema::sqlite::Sqlite.has_table(table)),
                DbBackend::Postgres => Ok(sea_schema::postgres::Postgres.has_table(table)),
                DbBackend::MySql => Ok(sea_schema::mysql::MySql.has_table(table)),
                other => Err(DbErr::BackendNotSupported {
                    db: other.as_str(),
                    ctx: "has_table",
                }),
            },
            Has::Table,
        )
        .await
    }

    pub(super) async fn has_column(&self, table: &str, column: &str) -> Result<bool, DbErr> {
        self.probe(
            |backend| match backend {
                // SQLite's table_info omits generated columns.
                DbBackend::Sqlite => Ok(Query::select()
                    .expr_as(Expr::col(Alias::new("name")).count().gt(0), Has::Column)
                    .from_function(
                        Func::cust(Alias::new("pragma_table_xinfo")).arg(table),
                        Alias::new("columns"),
                    )
                    .and_where(Expr::col(Alias::new("name")).eq(column))
                    .take()),
                DbBackend::Postgres => Ok(sea_schema::postgres::Postgres.has_column(table, column)),
                DbBackend::MySql => Ok(sea_schema::mysql::MySql.has_column(table, column)),
                other => Err(DbErr::BackendNotSupported {
                    db: other.as_str(),
                    ctx: "has_column",
                }),
            },
            Has::Column,
        )
        .await
    }

    pub(super) async fn has_index(&self, table: &str, index: &str) -> Result<bool, DbErr> {
        self.probe(
            |backend| match backend {
                DbBackend::Sqlite => Ok(sea_schema::sqlite::Sqlite.has_index(table, index)),
                DbBackend::Postgres => Ok(sea_schema::postgres::Postgres.has_index(table, index)),
                DbBackend::MySql => Ok(sea_schema::mysql::MySql.has_index(table, index)),
                other => Err(DbErr::BackendNotSupported {
                    db: other.as_str(),
                    ctx: "has_index",
                }),
            },
            Has::Index,
        )
        .await
    }
}

#[async_trait::async_trait]
pub(super) trait Migration<C: ConnectionTrait>: Sync {
    async fn up(&self, manager: &SchemaManager<'_, C>) -> Result<(), DbErr>;
}

async fn apply<C: ConnectionTrait>(db: &C) -> Result<(), DbErr> {
    let manager = SchemaManager::new(db);
    if !manager.has_table("seaql_migrations").await? {
        let mut table =
            Schema::new(db.get_database_backend()).create_table_from_entity(history::Entity);
        manager.execute(table.if_not_exists().take()).await?;
    }

    let applied: HashSet<_> = history::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .map(|row| row.version)
        .collect();
    let migrations = migrations::<C>();
    if let Some(version) = applied.iter().find(|version| {
        !migrations
            .iter()
            .any(|(known, _)| *known == version.as_str())
    }) {
        return Err(DbErr::Custom(format!(
            "Unknown applied migration: {version}"
        )));
    }

    for (version, migration) in migrations {
        if applied.contains(version) {
            continue;
        }
        tracing::info!(version, "Applying migration");
        migration.up(&manager).await?;
        history::Entity::insert(history::ActiveModel {
            version: Set(version.to_owned()),
            applied_at: Set(OffsetDateTime::now_utc().unix_timestamp()),
        })
        .exec(db)
        .await?;
    }
    Ok(())
}

pub(super) async fn run(db: &DatabaseConnection) -> Result<(), DbErr> {
    if db.get_database_backend() == DbBackend::MySql {
        return apply(db).await;
    }
    let transaction = db
        .begin_with_options(TransactionOptions {
            sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
            ..Default::default()
        })
        .await?;
    apply(&transaction).await?;
    transaction.commit().await
}

pub(crate) async fn has_index(
    db: &DatabaseConnection,
    table: &str,
    index: &str,
) -> Result<bool, DbErr> {
    SchemaManager::new(db).has_index(table, index).await
}

#[cfg(test)]
mod tests {
    use super::{EntityTrait, Schema, SchemaManager, Set, history, run};
    use crate::entities::{exclusion_group, prelude::ExclusionGroup};
    use crate::migration::m20261124_000001_initial_schema;
    use crate::migration::runner::Migration as _;
    use sea_orm::QueryOrder as _;
    use sea_orm::sea_query::{Alias, Index};
    use uuid::Uuid;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn upgrading_and_replaying_migrations_preserves_existing_history_and_allowlists()
    -> TestResult {
        let db = crate::db::connect("sqlite::memory:").await?;
        let manager = SchemaManager::new(&db);
        manager
            .execute(
                Schema::new(db.get_database_backend()).create_table_from_entity(history::Entity),
            )
            .await?;
        m20261124_000001_initial_schema::Migration
            .up(&manager)
            .await?;
        let initial_version = "m20261124_000001_initial_schema".to_owned();
        history::Entity::insert(history::ActiveModel {
            version: Set(initial_version.clone()),
            applied_at: Set(1_700_000_000),
        })
        .exec(&db)
        .await?;
        let id = Uuid::new_v4();
        let now = crate::timestamps::now_utc();
        ExclusionGroup::insert(exclusion_group::ActiveModel {
            id: Set(id),
            name: Set("existing-allowlist".to_owned()),
            is_global: Set(true),
            source_url: Set(Some("https://allowlist.example.org/feed.txt".to_owned())),
            refresh_interval_seconds: Set(Some(600)),
            last_synced_at: Set(Some(now)),
            created_at: Set(now),
            updated_at: Set(now),
            ..Default::default()
        })
        .exec_without_returning(&db)
        .await?;

        run(&db).await?;
        let history_query = history::Entity::find().order_by_asc(history::Column::Version);
        let upgraded = history_query.clone().all(&db).await?;
        assert_eq!(upgraded.len(), 5);
        assert_eq!(
            upgraded.first(),
            Some(&history::Model {
                version: initial_version,
                applied_at: 1_700_000_000,
            })
        );
        let allowlist = ExclusionGroup::find_by_id(id)
            .one(&db)
            .await?
            .ok_or("retained allowlist")?;
        assert!(allowlist.is_active);
        assert!(!allowlist.allow_empty);
        assert_eq!(allowlist.refresh_interval_seconds, Some(600));
        assert_eq!(allowlist.last_synced_at, Some(now));
        assert_eq!(allowlist.next_refresh_at, None);

        run(&db).await?;
        assert_eq!(history_query.all(&db).await?, upgraded);
        Ok(())
    }

    #[tokio::test]
    async fn portable_migrations_cover_clean_install_upgrade_interruption_and_storage() -> TestResult
    {
        let local = crate::db::connect("sqlite::memory:").await?;
        exercise_portable_migration(&local).await?;
        if let Ok(urls) = std::env::var("SIMPLY_DNS_DATABASE_TEST_URLS") {
            assert!(
                !urls.trim().is_empty(),
                "service database URLs were set but empty"
            );
            for url in urls.lines().map(str::trim).filter(|url| !url.is_empty()) {
                let service = crate::db::connect(url).await?;
                assert_ne!(service.get_database_backend(), sea_orm::DbBackend::Sqlite);
                exercise_portable_migration(&service).await?;
                service.close().await?;
            }
        }
        Ok(())
    }

    async fn exercise_portable_migration(db: &sea_orm::DatabaseConnection) -> TestResult {
        let manager = SchemaManager::new(db);
        let backend = db.get_database_backend();
        assert!(
            !manager.has_table("seaql_migrations").await?,
            "{backend:?}: tests require an empty database"
        );
        run(db).await?;
        assert_eq!(history::Entity::find().all(db).await?.len(), 5);
        assert!(
            manager
                .has_index("api_keys", "idx_api_keys_master_marker")
                .await?
        );
        assert!(
            manager
                .has_index("exclusion_sources", "idx_exclusion_sources_group")
                .await?
        );
        assert!(
            manager
                .has_index("exclusion_sources", "idx_exclusion_sources_group_name")
                .await?
        );
        // Recover if the marker column was committed before the unique index.
        manager
            .execute(
                Index::drop()
                    .name("idx_api_keys_master_marker")
                    .table(Alias::new("api_keys"))
                    .to_owned(),
            )
            .await?;
        m20261124_000001_initial_schema::Migration
            .up(&manager)
            .await?;
        assert!(
            manager
                .has_index("api_keys", "idx_api_keys_master_marker")
                .await?
        );
        reset_portable_schema(&manager).await?;

        let version = "m20261124_000001_initial_schema";
        manager
            .execute(Schema::new(backend).create_table_from_entity(history::Entity))
            .await?;
        m20261124_000001_initial_schema::Migration
            .up(&manager)
            .await?;
        history::Entity::insert(history::ActiveModel {
            version: Set(version.to_owned()),
            applied_at: Set(1_700_000_000),
        })
        .exec(db)
        .await?;
        let fixture = seed_legacy_credentials(db).await?;
        if backend == sea_orm::DbBackend::MySql {
            simulate_interrupted_mysql_ddl(&manager).await?;
        }
        run(db).await?;
        run(db).await?;
        let original = history::Entity::find_by_id(version)
            .one(db)
            .await?
            .ok_or("initial row")?;
        assert_eq!(original.applied_at, 1_700_000_000);

        let cipher = crate::crypto::SecretCipher::from_hex_key(&"34".repeat(32))?;
        crate::migration::protect_stored_credentials(db, &cipher).await?;
        verify_portable_credentials(db, &fixture, &cipher).await?;
        crate::migration::protect_stored_credentials(db, &cipher).await?;
        verify_portable_credentials(db, &fixture, &cipher).await?;
        verify_portable_storage(db, &fixture, cipher).await?;
        reset_portable_schema(&manager).await?;
        println!("{backend:?}: clean install, upgrade, interruption recovery, and storage passed");
        Ok(())
    }

    async fn reset_portable_schema(
        manager: &SchemaManager<'_, sea_orm::DatabaseConnection>,
    ) -> TestResult {
        use sea_orm::sea_query::{Alias, Table};
        for name in [
            "export_endpoint_exclusions",
            "export_endpoint_groups",
            "source_snapshots",
            "exclusion_source_snapshots",
            "exclusion_sources",
            "exclusion_snapshots",
            "exclusion_entries",
            "sync_logs",
            "audit_logs",
            "export_endpoints",
            "list_sources",
            "api_key_permissions",
            "exclusion_groups",
            "list_groups",
            "api_keys",
            "seaql_migrations",
        ] {
            manager
                .execute(Table::drop().table(Alias::new(name)).take())
                .await?;
        }
        Ok(())
    }

    async fn simulate_interrupted_mysql_ddl(
        manager: &SchemaManager<'_, sea_orm::DatabaseConnection>,
    ) -> TestResult {
        use sea_orm::sea_query::{Alias, ColumnDef, Table};
        manager
            .execute(
                Table::alter()
                    .table(Alias::new("exclusion_groups"))
                    .add_column(
                        ColumnDef::new(Alias::new("is_active"))
                            .boolean()
                            .not_null()
                            .default(true),
                    )
                    .take(),
            )
            .await?;
        manager
            .execute(
                Table::alter()
                    .table(Alias::new("export_endpoints"))
                    .rename_column(Alias::new("token_secret"), Alias::new("token_digest"))
                    .take(),
            )
            .await?;
        manager
            .execute(
                Table::alter()
                    .table(Alias::new("list_sources"))
                    .add_column(
                        ColumnDef::new(Alias::new("outbound_headers_sealed"))
                            .custom(Alias::new("LONGTEXT")),
                    )
                    .take(),
            )
            .await?;
        Ok(())
    }

    struct LegacyFixture {
        master: Uuid,
        group: Uuid,
        source: Uuid,
        endpoint: Uuid,
    }

    const LEGACY_TOKEN: &str = "synthetic-legacy-feed-token";
    const LEGACY_URL: &str = "https://feeds.example.test/list?key=synthetic-upstream-url";
    const LEGACY_CONFIG: &str =
        r#"{"headers":{"X-Test":"synthetic-upstream-header"},"allow_empty":false}"#;
    const LEGACY_KEY: &str = "synthetic-legacy-master-key";
    const LEGACY_SECRET: &str = "synthetic-legacy-master-secret";

    fn portable_master(
        id: Uuid,
        raw_key: &str,
    ) -> TestResult<crate::entities::api_key::ActiveModel> {
        use crate::entities::api_key;
        let now = crate::timestamps::now_utc();
        Ok(api_key::ActiveModel {
            id: Set(id),
            name: Set("Master fixture".to_owned()),
            prefix: Set("sample".to_owned()),
            key_hash: Set(crate::crypto::sha256_hex(raw_key.as_bytes())),
            signing_secret_encrypted: Set(
                crate::crypto::SecretCipher::Plaintext.seal(LEGACY_SECRET)?
            ),
            is_master: Set(true),
            is_active: Set(true),
            created_at: Set(now),
            updated_at: Set(now),
            ..Default::default()
        })
    }

    async fn seed_legacy_credentials(
        db: &sea_orm::DatabaseConnection,
    ) -> TestResult<LegacyFixture> {
        use crate::entities::{
            list_group, list_source,
            prelude::{ApiKey, ListGroup, ListSource},
        };
        use sea_orm::{
            ConnectionTrait as _,
            sea_query::{Alias, Query},
        };
        let fixture = LegacyFixture {
            master: Uuid::new_v4(),
            group: Uuid::new_v4(),
            source: Uuid::new_v4(),
            endpoint: Uuid::new_v4(),
        };
        ApiKey::insert(portable_master(fixture.master, LEGACY_KEY)?)
            .exec_without_returning(db)
            .await?;
        assert!(
            ApiKey::insert(portable_master(Uuid::new_v4(), "synthetic-second-master")?)
                .exec_without_returning(db)
                .await
                .is_err(),
            "generated marker enforces sole Master"
        );
        let now = crate::timestamps::now_utc();
        ListGroup::insert(list_group::ActiveModel {
            id: Set(fixture.group),
            name: Set("Legacy sources".to_owned()),
            created_at: Set(now),
            updated_at: Set(now),
            ..Default::default()
        })
        .exec_without_returning(db)
        .await?;
        ListSource::insert(list_source::ActiveModel {
            id: Set(fixture.source),
            group_id: Set(fixture.group),
            name: Set("Legacy upstream".to_owned()),
            source_kind: Set("REMOTE_URL".to_owned()),
            source_url: Set(Some(LEGACY_URL.to_owned())),
            parser_config_json: Set(Some(LEGACY_CONFIG.to_owned())),
            user_agent: Set(Some("synthetic-agent".to_owned())),
            created_at: Set(now),
            updated_at: Set(now),
            ..Default::default()
        })
        .exec_without_returning(db)
        .await?;
        db.execute(
            &Query::insert()
                .into_table(Alias::new("export_endpoints"))
                .columns(
                    [
                        "id",
                        "owner_key_id",
                        "name",
                        "token_secret",
                        "created_at",
                        "updated_at",
                    ]
                    .map(Alias::new),
                )
                .values_panic([
                    fixture.endpoint.into(),
                    fixture.master.into(),
                    "Legacy endpoint".into(),
                    LEGACY_TOKEN.into(),
                    now.into(),
                    now.into(),
                ])
                .take(),
        )
        .await?;
        Ok(fixture)
    }

    async fn verify_portable_credentials(
        db: &sea_orm::DatabaseConnection,
        fixture: &LegacyFixture,
        cipher: &crate::crypto::SecretCipher,
    ) -> TestResult {
        use crate::entities::prelude::{ApiKey, ExportEndpoint, ListSource};
        let ep = ExportEndpoint::find_by_id(fixture.endpoint)
            .one(db)
            .await?
            .ok_or("endpoint")?;
        assert_eq!(
            ep.token_digest,
            crate::crypto::sha256_hex(LEGACY_TOKEN.as_bytes())
        );
        assert_eq!(
            cipher.open(ep.token_sealed.as_deref().ok_or("token envelope")?)?,
            LEGACY_TOKEN
        );
        let source = ListSource::find_by_id(fixture.source)
            .one(db)
            .await?
            .ok_or("source")?;
        assert_eq!(
            source.parser_config_json.as_deref(),
            Some(r#"{"allow_empty":false}"#)
        );
        assert!(source.outbound_origin_digest.is_some());
        assert_eq!(
            cipher.open(source.source_url.as_deref().ok_or("URL envelope")?)?,
            LEGACY_URL
        );
        assert!(
            cipher
                .open(
                    source
                        .outbound_headers_sealed
                        .as_deref()
                        .ok_or("headers envelope")?
                )?
                .contains("synthetic-upstream-header")
        );
        let master = ApiKey::find_by_id(fixture.master)
            .one(db)
            .await?
            .ok_or("Master")?;
        assert!(
            master
                .signing_secret_encrypted
                .starts_with("v1.xchacha20poly1305.")
        );
        assert_eq!(
            cipher.open(&master.signing_secret_encrypted)?,
            LEGACY_SECRET
        );
        Ok(())
    }

    async fn verify_portable_storage(
        db: &sea_orm::DatabaseConnection,
        fixture: &LegacyFixture,
        cipher: crate::crypto::SecretCipher,
    ) -> TestResult {
        use crate::entities::{prelude::SourceSnapshot, source_snapshot};
        use crate::state::AppState;
        use std::sync::Arc;

        let state = AppState::new(
            db.clone(),
            Arc::new(crate::config::RuntimeConfig::default()),
            Arc::new(cipher),
        )?;
        state.master_pin.pin_at_boot(db).await?;
        let router = crate::create_app(state.clone());
        let contents = format!(
            "large.example.test\n{}",
            "# synthetic padding\n".repeat(10_000)
        );
        let create = signed_portable_request(
            &router,
            "POST",
            &format!("/api/groups/{}/sources", fixture.group),
            serde_json::json!({"name":"large inline", "manual_content":contents}),
        )
        .await?;
        assert_eq!(create.0, axum::http::StatusCode::CREATED, "{}", create.1);
        assert_eq!(create.1["manual_content"], contents);
        let source: Uuid = serde_json::from_value(create.1["id"].clone())?;
        let update = signed_portable_request(
            &router,
            "PUT",
            &format!("/api/sources/{source}"),
            serde_json::json!({"manual_content":format!("{contents}updated.example.test\n")}),
        )
        .await?;
        assert_eq!(update.0, axum::http::StatusCode::OK, "{}", update.1);
        assert_eq!(update.1["last_exact_count"], 2);

        let blob = vec![0x42; 150_000];
        SourceSnapshot::insert(source_snapshot::ActiveModel {
            source_id: Set(fixture.source),
            snapshot_gzip: Set(blob.clone()),
            content_sha256: Set(crate::crypto::sha256_hex(&blob)),
            captured_at: Set(crate::timestamps::now_utc()),
            ..Default::default()
        })
        .exec_without_returning(db)
        .await?;
        assert_eq!(
            SourceSnapshot::find_by_id(fixture.source)
                .one(db)
                .await?
                .ok_or("snapshot")?
                .snapshot_gzip,
            blob
        );
        verify_portable_exclusion_snapshot_storage(db, &state.cipher).await?;
        verify_portable_audit_bounds(db).await?;
        Ok(())
    }

    async fn verify_portable_exclusion_snapshot_storage(
        db: &sea_orm::DatabaseConnection,
        cipher: &crate::crypto::SecretCipher,
    ) -> TestResult {
        use crate::entities::{
            exclusion_group, exclusion_snapshot, exclusion_source, exclusion_source_snapshot,
            prelude::{
                ExclusionGroup, ExclusionSnapshot, ExclusionSource, ExclusionSourceSnapshot,
            },
        };

        let excl_group_id = Uuid::new_v4();
        let now = crate::timestamps::now_utc();
        ExclusionGroup::insert(exclusion_group::ActiveModel {
            id: Set(excl_group_id),
            name: Set(format!("portable-excl-{excl_group_id}")),
            is_global: Set(false),
            is_active: Set(true),
            allow_empty: Set(false),
            cached_count: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
            ..Default::default()
        })
        .exec_without_returning(db)
        .await?;

        let legacy_excl_blob = vec![0x3c; 150_000];
        ExclusionSnapshot::insert(exclusion_snapshot::ActiveModel {
            exclusion_group_id: Set(excl_group_id),
            entry_count: Set(1),
            snapshot_gzip: Set(legacy_excl_blob.clone()),
            captured_at: Set(now),
        })
        .exec_without_returning(db)
        .await?;
        assert_eq!(
            ExclusionSnapshot::find_by_id(excl_group_id)
                .one(db)
                .await?
                .ok_or("exclusion_snapshot")?
                .snapshot_gzip,
            legacy_excl_blob
        );

        let excl_src_id = Uuid::new_v4();
        ExclusionSource::insert(exclusion_source::ActiveModel {
            id: Set(excl_src_id),
            exclusion_group_id: Set(excl_group_id),
            name: Set(format!("portable-xsrc-{excl_src_id}")),
            source_url: Set(cipher.seal("https://allow.example.org/list.txt")?),
            parser_mode: Set("AUTO".to_owned()),
            is_active: Set(true),
            allow_empty: Set(false),
            cached_count: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
            ..Default::default()
        })
        .exec_without_returning(db)
        .await?;

        let excl_blob = vec![0x5a; 150_000];
        ExclusionSourceSnapshot::insert(exclusion_source_snapshot::ActiveModel {
            exclusion_source_id: Set(excl_src_id),
            snapshot_gzip: Set(excl_blob.clone()),
            content_sha256: Set(crate::crypto::sha256_hex(&excl_blob)),
            domains_count: Set(1),
            updated_at: Set(now),
        })
        .exec_without_returning(db)
        .await?;
        assert_eq!(
            ExclusionSourceSnapshot::find_by_id(excl_src_id)
                .one(db)
                .await?
                .ok_or("exclusion_source_snapshot")?
                .snapshot_gzip,
            excl_blob
        );
        Ok(())
    }

    async fn signed_portable_request(
        router: &axum::Router,
        method: &str,
        path: &str,
        value: serde_json::Value,
    ) -> TestResult<(axum::http::StatusCode, serde_json::Value)> {
        use crate::crypto::{canonical_v1_payload, compute_signature};
        use axum::{
            body::{Body, to_bytes},
            extract::ConnectInfo,
            http::Request,
        };
        use std::net::{Ipv4Addr, SocketAddr};
        use tower::ServiceExt as _;

        let raw = value.to_string();
        let timestamp = time::OffsetDateTime::now_utc().unix_timestamp().to_string();
        let tag = compute_signature(
            LEGACY_SECRET,
            &canonical_v1_payload(method, path, &timestamp, raw.as_bytes()),
        )
        .ok_or("could not sign request")?;
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("X-API-Key", LEGACY_KEY)
            .header("X-Timestamp", timestamp)
            .header("X-Signature-256", tag)
            .header("Content-Type", "application/json")
            .extension(ConnectInfo(SocketAddr::new(
                Ipv4Addr::LOCALHOST.into(),
                30_000,
            )))
            .body(Body::from(raw))?;
        let response = router.clone().oneshot(request).await?;
        let status = response.status();
        let data = to_bytes(response.into_body(), crate::MAX_REQUEST_BODY_BYTES).await?;
        Ok((status, serde_json::from_slice(&data)?))
    }

    async fn verify_portable_audit_bounds(db: &sea_orm::DatabaseConnection) -> TestResult {
        use crate::api::logs_settings::{AuditLogQuery, audit_log_select};
        use crate::entities::{audit_log, prelude::AuditLog};
        use time::macros::datetime;
        let center = datetime!(2026-11-26 12:00:00);
        for offset in [-1, 0, 1] {
            AuditLog::insert(audit_log::ActiveModel {
                id: Set(Uuid::new_v4()),
                api_key_name: Set("Fixture".to_owned()),
                api_key_prefix: Set("fixture".to_owned()),
                client_ip: Set("192.0.2.1".to_owned()),
                action: Set("PORTABLE_TIMESTAMP".to_owned()),
                target_resource: Set("fixture".to_owned()),
                created_at: Set(center + time::Duration::seconds(offset)),
                ..Default::default()
            })
            .exec_without_returning(db)
            .await?;
        }
        let bound = "2026-11-26T12:00:00Z".to_owned();
        let query = AuditLogQuery {
            action_exact: Some("PORTABLE_TIMESTAMP".to_owned()),
            from: Some(bound.clone()),
            until: Some(bound),
            ..Default::default()
        };
        let records = audit_log_select(db.get_database_backend(), &query)?
            .all(db)
            .await?;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].created_at, center);
        Ok(())
    }
}
