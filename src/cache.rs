//! In-memory Last-Known-Good snapshot store, exclusion matcher, subdomain deduplicator, and
//! endpoint format cache (`DnsCache`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QuerySelect};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

use crate::decompress::{decode_snapshot_gzip, decode_snapshot_gzip_with_categories};
use crate::domain::{RpzRules, init_public_suffixes, is_exportable_domain, strict_ancestors};
use crate::entities::{
    exclusion_entry, exclusion_group, exclusion_source, export_endpoint_exclusion,
    export_endpoint_group, list_group, list_source,
    prelude::{
        ExclusionEntry, ExclusionGroup, ExclusionSnapshot, ExclusionSource,
        ExclusionSourceSnapshot, ExportEndpoint, ExportEndpointExclusion, ExportEndpointGroup,
        ListGroup, ListSource, SourceSnapshot,
    },
};
use crate::error::AppError;
use crate::formats::{
    ExclusionRule, FeedVariant, OutputFormat, RenderMetadata, RenderedFeed, render_acl_filtered,
    render_exceptions, render_feed_variant, render_rpz, render_squidguard,
    render_squidguard_filtered, render_standalone, safe_slug,
};

/// Decompressed Last-Known-Good domain vectors held in RAM for a single source.
#[derive(Clone, Debug, Default)]
pub struct SourceDomainSnapshot {
    /// Sorted canonical exact domains.
    pub exact: Arc<Vec<String>>,
    /// Sorted canonical wildcard domains.
    pub wildcard: Arc<Vec<String>>,
    pub(crate) rpz_rules: Arc<RpzRules>,
    /// Optional per-category domain lists from multi-category TAR archives (`>= 2` categories).
    pub(crate) categories: Arc<BTreeMap<String, Arc<Vec<String>>>>,
}

/// Decompressed remote allowlist domains held in RAM for an exclusion group or source.
#[derive(Clone, Debug, Default)]
pub struct ExclusionRemoteSnapshot {
    // A wildcard wins when both forms name the same domain.
    pub(crate) domains: BTreeMap<String, bool>,
}

impl ExclusionRemoteSnapshot {
    pub(crate) fn from_domains(
        exact: impl IntoIterator<Item = String>,
        wildcard: impl IntoIterator<Item = String>,
    ) -> Self {
        let mut domains = BTreeMap::new();
        for domain in exact {
            domains.entry(domain).or_insert(false);
        }
        for domain in wildcard {
            domains.insert(domain, true);
        }
        Self { domains }
    }

    pub(crate) fn len(&self) -> usize {
        self.domains.len()
    }
}

pub(crate) fn truncate_to_seconds(dt: time::OffsetDateTime) -> time::OffsetDateTime {
    dt.replace_nanosecond(0).unwrap_or(dt)
}

/// Pre-compiled domain lists and lazily-rendered format cache for a single `export_endpoints` row.
#[derive(Clone, Debug)]
pub struct CompiledEndpoint {
    /// Endpoint UUID.
    pub endpoint_id: Uuid,
    /// Endpoint display name.
    pub name: String,
    /// Whether `dedupe_subdomains_on_plain` is enabled.
    pub dedupe_subdomains_on_plain: bool,
    /// Whether `include_header_comments` is enabled.
    pub include_header_comments: bool,
    /// Sorted surviving domains for plain exports (`hosts`, `onlydomains` when `dedupe_subdomains_on_plain == false`).
    pub plain_domains: Arc<Vec<String>>,
    /// Sorted domains where parent domains absorbed children (used for recursive formats and `onlydomains` when `dedupe_subdomains_on_plain == true`).
    pub recursive_domains: Arc<Vec<String>>,
    /// Sorted exclusions beneath a retained recursive parent.
    pub allow_exceptions: Vec<ExclusionRule>,
    /// Number of unique domains omitted or bypassed in formats that support exceptions.
    pub excluded_count: usize,
    /// Number of unique candidate domains omitted by exclusions.
    pub omitted_count: usize,
    /// Deterministic SOA serial for RPZ output.
    pub serial: u32,
    /// Deterministic RFC 3339 generation timestamp string.
    pub generated_iso: String,
    /// Monotonically increasing revision bumped only when effective output or configuration changes.
    pub revision: u64,
    /// Whole-second UTC `Last-Modified` timestamp associated with `revision`.
    pub last_modified: time::OffsetDateTime,
    /// Cached rendered feeds by `(`[`OutputFormat`]`, `[`FeedVariant`]`)`.
    pub rendered: HashMap<(OutputFormat, FeedVariant), Arc<RenderedFeed>>,
}

impl CompiledEndpoint {
    /// Returns (and caches) the default `List` representation for the output format.
    ///
    /// # Errors
    /// Returns an I/O error if gzip or `SquidGuard` archive encoding fails.
    pub fn render(&mut self, format: OutputFormat) -> io::Result<Arc<RenderedFeed>> {
        self.render_with_variant(format, FeedVariant::default())
    }

    /// Returns (and caches) a specific [`FeedVariant`] representation for `format`.
    ///
    /// # Errors
    /// Returns an I/O error if `variant` is unsupported for `format` or archive/gzip encoding fails.
    pub fn render_with_variant(
        &mut self,
        format: OutputFormat,
        variant: FeedVariant,
    ) -> io::Result<Arc<RenderedFeed>> {
        let key = (format, variant);
        if let Some(existing) = self.rendered.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let meta = self.metadata();
        let built = match variant {
            FeedVariant::List { leading_dot } => {
                let domains = self.list_domains_for(format);
                render_feed_variant(
                    domains,
                    &self.allow_exceptions,
                    format,
                    leading_dot,
                    &meta,
                    self.last_modified,
                )?
            }
            FeedVariant::Standalone => render_standalone(
                &self.plain_domains,
                &self.allow_exceptions,
                format,
                self.dedupe_subdomains_on_plain,
                &meta,
                self.last_modified,
            )?,
            FeedVariant::Exceptions => {
                let effective: Vec<String> = self
                    .allow_exceptions
                    .iter()
                    .map(|rule| rule.domain.clone())
                    .collect();
                render_exceptions(&effective, format, &meta, self.last_modified)?
            }
        };
        let built = Arc::new(built);
        self.rendered.insert(key, Arc::clone(&built));
        Ok(built)
    }

    fn list_domains_for(&self, format: OutputFormat) -> &[String] {
        if format == OutputFormat::Hosts || format.is_squid_family() {
            &self.plain_domains
        } else if format.blocks_subdomains_recursively() || self.dedupe_subdomains_on_plain {
            &self.recursive_domains
        } else {
            &self.plain_domains
        }
    }

    fn metadata(&self) -> RenderMetadata<'_> {
        RenderMetadata {
            endpoint_id: self.endpoint_id,
            endpoint_name: &self.name,
            include_header_comments: self.include_header_comments,
            serial: self.serial,
            generated_iso: &self.generated_iso,
        }
    }
}

struct CachedRender {
    feed: Arc<RenderedFeed>,
    excluded_count: usize,
    slug: String,
}

#[derive(Clone)]
struct RenderJob {
    endpoint_id: Uuid,
    name: String,
    dedupe_subdomains_on_plain: bool,
    include_header_comments: bool,
    plain_domains: Arc<Vec<String>>,
    recursive_domains: Arc<Vec<String>>,
    allow_exceptions: Arc<Vec<ExclusionRule>>,
    rpz: Arc<CompiledRpz>,
    categories: BTreeMap<String, Vec<Arc<Vec<String>>>>,
    serial: u32,
    generated_iso: String,
    revision: u64,
    last_modified: time::OffsetDateTime,
}

impl RenderJob {
    fn execute(
        &self,
        format: OutputFormat,
        variant: FeedVariant,
    ) -> Result<RenderedFeed, AppError> {
        let meta = RenderMetadata {
            endpoint_id: self.endpoint_id,
            endpoint_name: &self.name,
            include_header_comments: self.include_header_comments,
            serial: self.serial,
            generated_iso: &self.generated_iso,
        };
        let rendered = match variant {
            FeedVariant::List { leading_dot } => match format {
                OutputFormat::Rpz => render_rpz(
                    &self.rpz.exact,
                    &self.rpz.wildcard,
                    self.rpz.count,
                    &self.rpz.exceptions,
                    &meta,
                    self.last_modified,
                ),
                OutputFormat::SquidGuard => self.render_squidguard(&meta),
                OutputFormat::Hosts => render_feed_variant(
                    &self.plain_domains,
                    &self.allow_exceptions,
                    format,
                    leading_dot,
                    &meta,
                    self.last_modified,
                ),
                _ if format.is_squid_family() => render_feed_variant(
                    &self.plain_domains,
                    &self.allow_exceptions,
                    format,
                    leading_dot,
                    &meta,
                    self.last_modified,
                ),
                _ if format.blocks_subdomains_recursively() || self.dedupe_subdomains_on_plain => {
                    render_feed_variant(
                        &self.recursive_domains,
                        &self.allow_exceptions,
                        format,
                        leading_dot,
                        &meta,
                        self.last_modified,
                    )
                }
                _ => render_feed_variant(
                    &self.plain_domains,
                    &self.allow_exceptions,
                    format,
                    leading_dot,
                    &meta,
                    self.last_modified,
                ),
            },
            FeedVariant::Standalone => render_standalone(
                &self.plain_domains,
                &self.allow_exceptions,
                format,
                self.dedupe_subdomains_on_plain,
                &meta,
                self.last_modified,
            ),
            FeedVariant::Exceptions => {
                let effective: Vec<String> = self
                    .allow_exceptions
                    .iter()
                    .map(|rule| rule.domain.clone())
                    .collect();
                render_exceptions(&effective, format, &meta, self.last_modified)
            }
        };
        rendered.map_err(export_error)
    }

    fn render_squidguard(&self, meta: &RenderMetadata<'_>) -> io::Result<RenderedFeed> {
        let surviving: HashSet<_> = self.plain_domains.iter().map(String::as_str).collect();
        let categories = self.categories.iter().map(|(slug, snapshots)| {
            let domains = snapshots
                .iter()
                .flat_map(|domains| domains.iter().map(String::as_str))
                .filter(|domain| surviving.contains(domain));
            (slug.clone(), domains)
        });
        render_squidguard(
            categories.collect(),
            &self.allow_exceptions,
            meta,
            self.last_modified,
        )
    }

    fn render_filtered_squid(
        &self,
        format: OutputFormat,
        variant: FeedVariant,
        selected_categories: &[String],
    ) -> Result<RenderedFeed, AppError> {
        let wanted: HashSet<&str> = selected_categories.iter().map(String::as_str).collect();
        let matched: BTreeMap<String, &Vec<Arc<Vec<String>>>> = self
            .categories
            .iter()
            .filter(|(key, _)| wanted.contains(key.to_ascii_lowercase().as_str()))
            .map(|(k, v)| (k.clone(), v))
            .collect();
        if matched.is_empty() {
            return Err(AppError::NotFound);
        }
        let matched_keys: Vec<String> = matched.keys().cloned().collect();
        let meta = RenderMetadata {
            endpoint_id: self.endpoint_id,
            endpoint_name: &self.name,
            include_header_comments: self.include_header_comments,
            serial: self.serial,
            generated_iso: &self.generated_iso,
        };
        let surviving: HashSet<_> = self.plain_domains.iter().map(String::as_str).collect();
        let rendered = match (format, variant) {
            (OutputFormat::SquidGuard, FeedVariant::List { .. }) => {
                let categories = matched.into_iter().map(|(slug, snapshots)| {
                    let domains = snapshots
                        .iter()
                        .flat_map(|domains| domains.iter().map(String::as_str))
                        .filter(|domain| surviving.contains(domain));
                    (slug, domains)
                });
                render_squidguard_filtered(
                    categories.collect(),
                    &self.allow_exceptions,
                    &matched_keys,
                    &meta,
                    self.last_modified,
                )
            }
            (OutputFormat::Squid | OutputFormat::SquidDot, FeedVariant::List { leading_dot }) => {
                let domains = matched.into_values().flat_map(|snapshots| {
                    snapshots
                        .iter()
                        .flat_map(|domains| domains.iter().map(String::as_str))
                        .filter(|domain| surviving.contains(domain))
                });
                render_acl_filtered(
                    domains,
                    &self.allow_exceptions,
                    format,
                    leading_dot || format == OutputFormat::SquidDot,
                    &matched_keys,
                    &meta,
                    self.last_modified,
                )
            }
            _ => {
                return Err(AppError::InvalidInput(
                    "category query parameter applies only to squid, squiddot, and squidguard"
                        .to_owned(),
                ));
            }
        };
        rendered.map_err(export_error)
    }
}

const MAX_FILTERED_CACHE_ENTRIES: usize = 64;
type FilteredCacheKey = (OutputFormat, FeedVariant, Vec<String>);

fn match_category_keys(
    categories: &BTreeMap<String, Vec<Arc<Vec<String>>>>,
    selected_categories: &[String],
) -> Vec<String> {
    let wanted: HashSet<&str> = selected_categories.iter().map(String::as_str).collect();
    categories
        .keys()
        .filter(|key| wanted.contains(key.to_ascii_lowercase().as_str()))
        .cloned()
        .collect()
}

struct CachedEndpoint {
    compiled: CompiledEndpoint,
    allow_exceptions_arc: Arc<Vec<ExclusionRule>>,
    rpz: Arc<CompiledRpz>,
    slug: String,
    categories: BTreeMap<String, Vec<Arc<Vec<String>>>>,
    rendered_filtered: HashMap<FilteredCacheKey, Arc<RenderedFeed>>,
    group_ids: Vec<Uuid>,
    active_exclusion_group_ids: Vec<Uuid>,
}

impl CachedEndpoint {
    fn make_render_job(&self) -> RenderJob {
        RenderJob {
            endpoint_id: self.compiled.endpoint_id,
            name: self.compiled.name.clone(),
            dedupe_subdomains_on_plain: self.compiled.dedupe_subdomains_on_plain,
            include_header_comments: self.compiled.include_header_comments,
            plain_domains: Arc::clone(&self.compiled.plain_domains),
            recursive_domains: Arc::clone(&self.compiled.recursive_domains),
            allow_exceptions: Arc::clone(&self.allow_exceptions_arc),
            rpz: Arc::clone(&self.rpz),
            categories: self.categories.clone(),
            serial: self.compiled.serial,
            generated_iso: self.compiled.generated_iso.clone(),
            revision: self.compiled.revision,
            last_modified: self.compiled.last_modified,
        }
    }

    fn render(
        &mut self,
        format: OutputFormat,
        variant: FeedVariant,
    ) -> Result<Arc<RenderedFeed>, AppError> {
        let key = (format, variant);
        if let Some(existing) = self.compiled.rendered.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let built = Arc::new(self.make_render_job().execute(format, variant)?);
        self.compiled.rendered.insert(key, Arc::clone(&built));
        Ok(built)
    }

    fn reuse_generation(&mut self, previous: &Self) {
        let current = &mut self.compiled;
        let prior = &previous.compiled;
        let core_unchanged = current.plain_domains == prior.plain_domains
            && current.recursive_domains == prior.recursive_domains
            && current.allow_exceptions == prior.allow_exceptions
            && self.rpz.same_output(&previous.rpz)
            && current.name == prior.name
            && current.dedupe_subdomains_on_plain == prior.dedupe_subdomains_on_plain
            && current.include_header_comments == prior.include_header_comments;

        if core_unchanged && self.categories == previous.categories {
            current.serial = prior.serial;
            current.generated_iso.clone_from(&prior.generated_iso);
            current.revision = prior.revision;
            current.last_modified = prior.last_modified;
            current.rendered.clone_from(&prior.rendered);
        } else if core_unchanged {
            current.serial = prior.serial;
            current.generated_iso.clone_from(&prior.generated_iso);
            current.revision = prior.revision.saturating_add(1);
            current.last_modified = current.last_modified.max(
                prior
                    .last_modified
                    .saturating_add(time::Duration::seconds(1)),
            );
            current.rendered.clone_from(&prior.rendered);
            current
                .rendered
                .remove(&(OutputFormat::SquidGuard, FeedVariant::default()));
        } else {
            current.serial = current.serial.max(prior.serial.saturating_add(1));
            current.revision = prior.revision.saturating_add(1);
            current.last_modified = current.last_modified.max(
                prior
                    .last_modified
                    .saturating_add(time::Duration::seconds(1)),
            );
        }
    }

    fn render_result(&self, feed: Arc<RenderedFeed>) -> CachedRender {
        CachedRender {
            excluded_count: self.excluded_count_for(feed.format),
            feed,
            slug: self.slug.clone(),
        }
    }

    fn excluded_count_for(&self, format: OutputFormat) -> usize {
        if format == OutputFormat::Rpz {
            self.rpz.excluded_count
        } else if format.supports_allow_exceptions() || format.supports_companion_or_standalone() {
            self.compiled.excluded_count
        } else {
            self.compiled.omitted_count
        }
    }
}

fn snapshot_count_matches(decoded: usize, stored: i64) -> bool {
    usize::try_from(stored) == Ok(decoded)
}

type RenderFlightKey = (Uuid, OutputFormat, FeedVariant);

#[derive(Default)]
struct CacheInner {
    source_blobs: HashMap<Uuid, SourceDomainSnapshot>,
    exclusion_blobs: HashMap<Uuid, ExclusionRemoteSnapshot>,
    exclusion_source_blobs: HashMap<Uuid, ExclusionRemoteSnapshot>,
    compiled_endpoints: HashMap<Uuid, CachedEndpoint>,
    unique_cached_domains: usize,
}

/// Concurrent in-memory DNS blocklist cache hydrated at boot and kept in sync across mutations.
#[derive(Clone)]
pub struct DnsCache {
    inner: Arc<RwLock<CacheInner>>,
    hydrated: Arc<AtomicBool>,
    compile_lock: Arc<Mutex<()>>,
    render_flights: Arc<std::sync::Mutex<HashMap<RenderFlightKey, Weak<Mutex<()>>>>>,
    dirty_recompile: Arc<AtomicBool>,
    protected_suffixes: Arc<BTreeSet<String>>,
    export_dir: Option<Arc<PathBuf>>,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsCache {
    /// Constructs an empty, not-yet-hydrated [`DnsCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_settings(BTreeSet::new(), None)
    }

    pub(crate) fn with_settings(
        protected_suffixes: BTreeSet<String>,
        export_dir: Option<PathBuf>,
    ) -> Self {
        init_public_suffixes();
        Self {
            inner: Arc::new(RwLock::new(CacheInner::default())),
            hydrated: Arc::new(AtomicBool::new(false)),
            compile_lock: Arc::default(),
            render_flights: Arc::default(),
            dirty_recompile: Arc::default(),
            protected_suffixes: Arc::new(protected_suffixes),
            export_dir: export_dir.map(Arc::new),
        }
    }

    fn render_flight(&self, key: RenderFlightKey) -> Arc<Mutex<()>> {
        let mut flights = self
            .render_flights
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = flights.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        flights.retain(|_, flight| flight.strong_count() > 0);
        let mutex = Arc::new(Mutex::new(()));
        flights.insert(key, Arc::downgrade(&mutex));
        mutex
    }

    /// Returns `true` once boot hydration from persistent snapshots has completed.
    #[must_use]
    pub fn is_hydrated(&self) -> bool {
        self.hydrated.load(Ordering::Acquire)
    }

    /// Marks the cache hydrated (test helper when constructing synthetic state).
    pub fn mark_hydrated(&self) {
        self.hydrated.store(true, Ordering::Release);
    }

    /// Returns the total unique domains across all cached source snapshots.
    pub async fn unique_cached_domains_count(&self) -> usize {
        self.inner.read().await.unique_cached_domains
    }

    /// Returns the compiled `(revision, last_modified)` for `endpoint_id`, if present.
    pub async fn endpoint_revision_and_last_modified(
        &self,
        endpoint_id: Uuid,
    ) -> Option<(u64, time::OffsetDateTime)> {
        let guard = self.inner.read().await;
        guard
            .compiled_endpoints
            .get(&endpoint_id)
            .map(|ep| (ep.compiled.revision, ep.compiled.last_modified))
    }

    /// Hydrates all `source_snapshots`, `exclusion_snapshots`, `exclusion_source_snapshots`, and
    /// compiled `export_endpoints` from the database at startup so `/ready` and `/feed/v1/*`
    /// serve immediately with zero network wait.
    ///
    /// # Errors
    /// Returns [`AppError`] if the database fails or a stored snapshot cannot be verified.
    pub async fn hydrate_from_db(
        &self,
        db: &DatabaseConnection,
        max_decompressed_bytes: u64,
    ) -> Result<(), AppError> {
        self.hydrated.store(false, Ordering::Release);
        let source_snaps = SourceSnapshot::find().all(db).await?;
        let mut source_blobs = HashMap::with_capacity(source_snaps.len());
        for snap in source_snaps {
            let (exact, wildcard, rpz_rules, raw_categories) =
                decode_snapshot_gzip_with_categories(
                    &snap.snapshot_gzip,
                    max_decompressed_bytes,
                    Some(&snap.content_sha256),
                )
                .map_err(|err| {
                    tracing::error!(source_id = %snap.source_id, %err, "Invalid stored source snapshot");
                    AppError::Internal
                })?;
            if !snapshot_count_matches(exact.len(), snap.exact_count)
                || !snapshot_count_matches(wildcard.len(), snap.wildcard_count)
            {
                tracing::error!(source_id = %snap.source_id, "Stored source snapshot counts do not match");
                return Err(AppError::Internal);
            }
            let categories = raw_categories
                .into_iter()
                .map(|(k, v)| (k, Arc::new(v)))
                .collect();
            source_blobs.insert(
                snap.source_id,
                SourceDomainSnapshot {
                    exact: Arc::new(exact),
                    wildcard: Arc::new(wildcard),
                    rpz_rules: Arc::new(rpz_rules),
                    categories: Arc::new(categories),
                },
            );
        }

        let excl_snaps = ExclusionSnapshot::find().all(db).await?;
        let mut exclusion_blobs = HashMap::with_capacity(excl_snaps.len());
        for snap in excl_snaps {
            let (exact, wildcard, _) =
                decode_snapshot_gzip(&snap.snapshot_gzip, max_decompressed_bytes, None)
                    .map_err(|err| {
                        tracing::error!(exclusion_group_id = %snap.exclusion_group_id, %err, "Invalid stored exclusion snapshot");
                        AppError::Internal
                    })?;
            let remote = ExclusionRemoteSnapshot::from_domains(exact, wildcard);
            if !snapshot_count_matches(remote.len(), snap.entry_count) {
                tracing::error!(exclusion_group_id = %snap.exclusion_group_id, "Stored exclusion snapshot count does not match");
                return Err(AppError::Internal);
            }
            exclusion_blobs.insert(snap.exclusion_group_id, remote);
        }

        let excl_src_snaps = ExclusionSourceSnapshot::find().all(db).await?;
        let mut exclusion_source_blobs = HashMap::with_capacity(excl_src_snaps.len());
        for snap in excl_src_snaps {
            let (exact, wildcard, _) = decode_snapshot_gzip(
                &snap.snapshot_gzip,
                max_decompressed_bytes,
                Some(&snap.content_sha256),
            )
            .map_err(|err| {
                tracing::error!(exclusion_source_id = %snap.exclusion_source_id, %err, "Invalid stored exclusion source snapshot");
                AppError::Internal
            })?;
            let remote = ExclusionRemoteSnapshot::from_domains(exact, wildcard);
            if !snapshot_count_matches(remote.len(), snap.domains_count) {
                tracing::error!(exclusion_source_id = %snap.exclusion_source_id, "Stored exclusion source snapshot count does not match");
                return Err(AppError::Internal);
            }
            exclusion_source_blobs.insert(snap.exclusion_source_id, remote);
        }

        {
            let mut guard = self.inner.write().await;
            guard.source_blobs = source_blobs;
            guard.exclusion_blobs = exclusion_blobs;
            guard.exclusion_source_blobs = exclusion_source_blobs;
        }

        self.recompile_all_from_db(db).await?;
        self.hydrated.store(true, Ordering::Release);
        Ok(())
    }

    /// Updates a single source's in-memory snapshot and recompiles endpoints.
    ///
    /// # Errors
    /// Returns [`AppError`] if reloading metadata from the database fails.
    pub async fn set_source_snapshot(
        &self,
        db: &DatabaseConnection,
        source_id: Uuid,
        exact: Vec<String>,
        wildcard: Vec<String>,
    ) -> Result<(), AppError> {
        self.store_source_snapshot(
            db,
            source_id,
            SourceDomainSnapshot {
                exact: Arc::new(exact),
                wildcard: Arc::new(wildcard),
                ..SourceDomainSnapshot::default()
            },
        )
        .await
    }

    pub(crate) async fn store_source_snapshot(
        &self,
        db: &DatabaseConnection,
        source_id: Uuid,
        snapshot: SourceDomainSnapshot,
    ) -> Result<(), AppError> {
        self.inner
            .write()
            .await
            .source_blobs
            .insert(source_id, snapshot);
        self.recompile_all_from_db(db).await
    }

    /// Removes a deleted source's snapshot from memory and recompiles endpoints.
    ///
    /// # Errors
    /// Returns [`AppError`] if reloading metadata from the database fails.
    pub async fn remove_source_snapshot(
        &self,
        db: &DatabaseConnection,
        source_id: Uuid,
    ) -> Result<(), AppError> {
        {
            let mut guard = self.inner.write().await;
            guard.source_blobs.remove(&source_id);
        }
        self.recompile_all_from_db(db).await
    }

    /// Replaces an exclusion snapshot supplied as a legacy list of subtree rules.
    ///
    /// # Errors
    /// Returns [`AppError`] if reloading metadata from the database fails.
    pub async fn set_exclusion_snapshot(
        &self,
        db: &DatabaseConnection,
        exclusion_group_id: Uuid,
        domains: Vec<String>,
    ) -> Result<(), AppError> {
        self.set_scoped_exclusion_snapshot(
            db,
            exclusion_group_id,
            ExclusionRemoteSnapshot::from_domains([], domains),
        )
        .await
    }

    pub(crate) async fn set_scoped_exclusion_snapshot(
        &self,
        db: &DatabaseConnection,
        exclusion_group_id: Uuid,
        snapshot: ExclusionRemoteSnapshot,
    ) -> Result<(), AppError> {
        self.inner
            .write()
            .await
            .exclusion_blobs
            .insert(exclusion_group_id, snapshot);
        self.recompile_all_from_db(db).await
    }

    /// Removes a deleted exclusion group's snapshot (and any child source snapshots) from memory and recompiles endpoints.
    ///
    /// # Errors
    /// Returns [`AppError`] if reloading metadata from the database fails.
    pub async fn remove_exclusion_snapshot(
        &self,
        db: &DatabaseConnection,
        exclusion_group_id: Uuid,
    ) -> Result<(), AppError> {
        let remaining_source_ids: HashSet<Uuid> = ExclusionSource::find()
            .all(db)
            .await?
            .into_iter()
            .map(|src| src.id)
            .collect();
        {
            let mut guard = self.inner.write().await;
            guard.exclusion_blobs.remove(&exclusion_group_id);
            guard
                .exclusion_source_blobs
                .retain(|id, _| remaining_source_ids.contains(id));
        }
        self.recompile_all_from_db(db).await
    }

    pub(crate) async fn set_scoped_exclusion_source_snapshot(
        &self,
        db: &DatabaseConnection,
        exclusion_source_id: Uuid,
        snapshot: ExclusionRemoteSnapshot,
    ) -> Result<(), AppError> {
        self.inner
            .write()
            .await
            .exclusion_source_blobs
            .insert(exclusion_source_id, snapshot);
        self.recompile_all_from_db(db).await
    }

    /// Removes a deleted `exclusion_sources` snapshot from memory and recompiles endpoints.
    ///
    /// # Errors
    /// Returns [`AppError`] if reloading metadata from the database fails.
    pub async fn remove_exclusion_source_snapshot(
        &self,
        db: &DatabaseConnection,
        exclusion_source_id: Uuid,
    ) -> Result<(), AppError> {
        {
            let mut guard = self.inner.write().await;
            guard.exclusion_source_blobs.remove(&exclusion_source_id);
        }
        self.recompile_all_from_db(db).await
    }

    pub(crate) async fn retry_dirty_recompile(
        &self,
        db: &DatabaseConnection,
    ) -> Result<(), AppError> {
        if self.dirty_recompile.load(Ordering::Acquire) {
            let _compilation = self.compile_lock.lock().await;
            if self.dirty_recompile.load(Ordering::Acquire) {
                self.recompile_locked(db).await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn reconcile_after_commit(&self, db: &DatabaseConnection) {
        if self.recompile_all_from_db(db).await.is_err() {
            tracing::warn!("Committed configuration is waiting for cache reconciliation");
        }
    }

    /// Reloads lightweight relational metadata (groups, sources without blobs, exclusions,
    /// endpoints) and recompiles every endpoint's domain sets in memory.
    ///
    /// # Errors
    /// Returns [`AppError`] if querying metadata tables fails.
    pub async fn recompile_all_from_db(&self, db: &DatabaseConnection) -> Result<(), AppError> {
        // Serialize metadata reads and publication so an older compilation cannot overwrite a
        // later edit or refresh after its own compilation finishes.
        let _compilation = self.compile_lock.lock().await;
        self.recompile_locked(db).await
    }

    async fn recompile_locked(&self, db: &DatabaseConnection) -> Result<(), AppError> {
        self.dirty_recompile.store(true, Ordering::Release);
        let mut inputs = load_compile_inputs(db).await?;
        let now = truncate_to_seconds(time::OffsetDateTime::now_utc());
        let serial = u32::try_from(now.unix_timestamp().clamp(1, i64::from(u32::MAX))).unwrap_or(1);
        let now_prim = time::PrimitiveDateTime::new(now.date(), now.time());
        let generated_iso = crate::timestamps::format_rfc3339(now_prim)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

        let (unique_cached_domains, compiled_map, exports) = {
            let guard = self.inner.read().await;
            let unique_cached_domains = count_unique_source_domains(&guard.source_blobs);

            let ctx = CompileContext {
                sources_by_group: &inputs.sources_by_group,
                global_excl_ids: &inputs.global_excl_ids,
                legacy_excl_url_ids: &inputs.legacy_excl_url_ids,
                manual_excl_by_group: &inputs.manual_excl_by_group,
                excl_sources_by_group: &inputs.excl_sources_by_group,
                ep_group_map: &inputs.ep_group_map,
                ep_excl_map: &inputs.ep_excl_map,
                source_blobs: &guard.source_blobs,
                exclusion_blobs: &guard.exclusion_blobs,
                exclusion_source_blobs: &guard.exclusion_source_blobs,
                serial,
                generated_iso: &generated_iso,
                last_modified: now,
                protected_suffixes: &self.protected_suffixes,
            };

            let mut compiled_map = HashMap::with_capacity(inputs.endpoints.len());
            let mut exports = Vec::new();
            for ep in inputs.endpoints {
                let default = ep.default_format.parse::<OutputFormat>();
                let export = ep.is_active && self.export_dir.is_some();
                let slug = inputs
                    .endpoint_slugs
                    .remove(&ep.id)
                    .unwrap_or_else(|| safe_slug(&ep.name));
                let mut compiled_ep = build_compiled_endpoint(ep, slug, &ctx);
                if let Some(previous) = guard
                    .compiled_endpoints
                    .get(&compiled_ep.compiled.endpoint_id)
                {
                    compiled_ep.reuse_generation(previous);
                }
                if let Ok(default) = default {
                    let rendered = compiled_ep.render(default, FeedVariant::default())?;
                    if export && default.is_squid_family() {
                        let filename = format!("{}.{}", compiled_ep.slug, default.file_extension());
                        exports.push((filename, rendered));
                    }
                }
                compiled_map.insert(compiled_ep.compiled.endpoint_id, compiled_ep);
            }
            (unique_cached_domains, compiled_map, exports)
        };

        self.publish_exports(exports).await?;
        {
            let mut guard = self.inner.write().await;
            guard.unique_cached_domains = unique_cached_domains;
            guard.compiled_endpoints = compiled_map;
        }
        self.dirty_recompile.store(false, Ordering::Release);
        Ok(())
    }

    async fn publish_exports(
        &self,
        exports: Vec<(String, Arc<RenderedFeed>)>,
    ) -> Result<(), AppError> {
        if let Some(dir) = self.export_dir.clone().filter(|_| !exports.is_empty()) {
            tokio::task::spawn_blocking(move || {
                std::fs::create_dir_all(dir.as_path())?;
                for (filename, rendered) in exports {
                    write_file_atomic(&dir.join(filename), rendered.as_bytes())?;
                }
                Ok::<(), io::Error>(())
            })
            .await
            .map_err(export_error)?
            .map_err(export_error)?;
        }

        Ok(())
    }

    /// Retrieves the default rendered feed and exclusion count for the endpoint and format.
    ///
    /// # Errors
    /// Returns an error if rendering fails.
    pub async fn get_rendered_endpoint(
        &self,
        endpoint_id: Uuid,
        format: OutputFormat,
    ) -> Result<Option<(Arc<RenderedFeed>, usize)>, AppError> {
        Ok(self
            .get_rendered_matching(endpoint_id, format, FeedVariant::default(), |_| true)
            .await?
            .map(|rendered| (rendered.feed, rendered.excluded_count)))
    }

    pub(crate) async fn get_feed_download(
        &self,
        endpoint_id: Uuid,
        format: OutputFormat,
        variant: FeedVariant,
    ) -> Result<Option<(Arc<RenderedFeed>, String)>, AppError> {
        Ok(self
            .get_rendered_matching(endpoint_id, format, variant, |_| true)
            .await?
            .map(|rendered| (rendered.feed, rendered.slug)))
    }

    pub(crate) async fn get_feed_download_filtered(
        &self,
        endpoint_id: Uuid,
        format: OutputFormat,
        variant: FeedVariant,
        selected_categories: &[String],
    ) -> Result<Option<(Arc<RenderedFeed>, String)>, AppError> {
        if !matches!(
            (format, variant),
            (
                OutputFormat::SquidGuard | OutputFormat::Squid | OutputFormat::SquidDot,
                FeedVariant::List { .. }
            )
        ) {
            return Err(AppError::InvalidInput(
                "category query parameter applies only to squid, squiddot, and squidguard"
                    .to_owned(),
            ));
        }
        let (job, slug, matched_keys, cache_key) = {
            let guard = self.inner.read().await;
            let Some(ep) = guard.compiled_endpoints.get(&endpoint_id) else {
                return Ok(None);
            };
            let matched_keys = match_category_keys(&ep.categories, selected_categories);
            if matched_keys.is_empty() {
                return Err(AppError::NotFound);
            }
            let cache_key = (format, variant, matched_keys.clone());
            if let Some(cached) = ep.rendered_filtered.get(&cache_key) {
                return Ok(Some((Arc::clone(cached), ep.slug.clone())));
            }
            (
                ep.make_render_job(),
                ep.slug.clone(),
                matched_keys,
                cache_key,
            )
        };
        let revision = job.revision;
        let rendered = tokio::task::spawn_blocking(move || {
            job.render_filtered_squid(format, variant, &matched_keys)
        })
        .await
        .map_err(|err| {
            tracing::error!(%err, endpoint_id = %endpoint_id, "Filtered squid render task failed");
            AppError::Internal
        })??;
        let built = Arc::new(rendered);
        let mut guard = self.inner.write().await;
        let Some(ep) = guard.compiled_endpoints.get_mut(&endpoint_id) else {
            return Ok(None);
        };
        if ep.compiled.revision == revision {
            if ep.rendered_filtered.len() >= MAX_FILTERED_CACHE_ENTRIES
                && !ep.rendered_filtered.contains_key(&cache_key)
            {
                ep.rendered_filtered.clear();
            }
            let entry = ep
                .rendered_filtered
                .entry(cache_key)
                .or_insert_with(|| Arc::clone(&built));
            return Ok(Some((Arc::clone(entry), ep.slug.clone())));
        }
        Ok(Some((built, slug)))
    }

    pub(crate) async fn get_rendered_endpoint_for_links(
        &self,
        endpoint_id: Uuid,
        format: OutputFormat,
        group_ids: &[Uuid],
        exclusion_group_ids: &[Uuid],
    ) -> Result<Option<(Arc<RenderedFeed>, usize)>, AppError> {
        // A concurrent or failed recompile can leave a generation with different links.
        Ok(self
            .get_rendered_matching(endpoint_id, format, FeedVariant::default(), |ep| {
                ep.group_ids.len() == group_ids.len()
                    && ep.group_ids.iter().all(|id| group_ids.contains(id))
                    && ep
                        .active_exclusion_group_ids
                        .iter()
                        .all(|id| exclusion_group_ids.contains(id))
            })
            .await?
            .map(|rendered| (rendered.feed, rendered.excluded_count)))
    }

    async fn get_rendered_matching(
        &self,
        endpoint_id: Uuid,
        format: OutputFormat,
        variant: FeedVariant,
        matches: impl Fn(&CachedEndpoint) -> bool,
    ) -> Result<Option<CachedRender>, AppError> {
        let key = (format, variant);
        {
            let guard = self.inner.read().await;
            let Some(ep) = guard
                .compiled_endpoints
                .get(&endpoint_id)
                .filter(|ep| matches(ep))
            else {
                return Ok(None);
            };
            if let Some(rendered) = ep.compiled.rendered.get(&key) {
                return Ok(Some(ep.render_result(Arc::clone(rendered))));
            }
        }

        let flight = self.render_flight((endpoint_id, format, variant));
        let _single_flight = flight.lock().await;

        let job = {
            let guard = self.inner.read().await;
            let Some(ep) = guard
                .compiled_endpoints
                .get(&endpoint_id)
                .filter(|ep| matches(ep))
            else {
                return Ok(None);
            };
            if let Some(rendered) = ep.compiled.rendered.get(&key) {
                return Ok(Some(ep.render_result(Arc::clone(rendered))));
            }
            ep.make_render_job()
        };

        let built = Arc::new(job.execute(format, variant)?);

        let mut guard = self.inner.write().await;
        let Some(ep) = guard
            .compiled_endpoints
            .get_mut(&endpoint_id)
            .filter(|ep| matches(ep))
        else {
            return Ok(None);
        };
        if ep.compiled.revision == job.revision {
            let entry = ep
                .compiled
                .rendered
                .entry(key)
                .or_insert_with(|| Arc::clone(&built));
            let cached = Arc::clone(entry);
            Ok(Some(ep.render_result(cached)))
        } else {
            let rendered = ep.render(format, variant)?;
            Ok(Some(ep.render_result(rendered)))
        }
    }

    /// Computes deduplicated `(exact_count, wildcard_count)` across all active sources of `group_id`.
    pub async fn compute_group_counts(&self, active_source_ids: &[Uuid]) -> (i64, i64) {
        let guard = self.inner.read().await;
        let mut exact = HashSet::new();
        let mut wildcard = HashSet::new();
        for sid in active_source_ids {
            if let Some(snap) = guard.source_blobs.get(sid) {
                for d in snap.wildcard.iter() {
                    wildcard.insert(d.as_str());
                }
                for d in snap.exact.iter() {
                    exact.insert(d.as_str());
                }
            }
        }
        exact.retain(|d| !wildcard.contains(d));
        let exact_i64 = i64::try_from(exact.len()).unwrap_or(i64::MAX);
        let wild_i64 = i64::try_from(wildcard.len()).unwrap_or(i64::MAX);
        (exact_i64, wild_i64)
    }
}

/// Writes and syncs a same-directory temporary file before atomically replacing the target.
pub(crate) fn write_file_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut pending = tempfile::NamedTempFile::new_in(dir)?;
    pending.write_all(bytes)?;
    pending.as_file().sync_all()?;
    pending.persist(target).map_err(|err| err.error)?;
    Ok(())
}

fn export_error(error: impl std::fmt::Display) -> AppError {
    tracing::error!(%error, "Could not render or write a feed export");
    AppError::Internal
}

fn unique_slugs<'a>(names: impl Iterator<Item = (Uuid, &'a str)>) -> HashMap<Uuid, String> {
    let mut slugs: HashMap<_, _> = names.map(|(id, name)| (id, safe_slug(name))).collect();
    let mut counts = HashMap::new();
    for slug in slugs.values() {
        *counts.entry(slug.clone()).or_insert(0usize) += 1;
    }
    for (id, slug) in &mut slugs {
        if counts.get(slug).is_some_and(|count| *count > 1) {
            // Underscores are reserved for disambiguation and cannot come from safe_slug.
            slug.truncate(31);
            *slug = format!("{slug}_{}", id.simple());
        }
    }
    slugs
}

fn truncate_at_char_boundary(value: &str, max_bytes: usize) -> &str {
    if max_bytes >= value.len() {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// Joins `<source-slug>` and `<category-slug>` with `.` while keeping `<key>/domains` within the
/// 100-byte POSIX USTAR header name limit.
fn compose_category_key(src_slug: &str, cat_slug: &str) -> String {
    const MAX_KEY_LEN: usize = 100 - "/domains".len();
    let src = src_slug.to_ascii_lowercase();
    let cat = cat_slug.to_ascii_lowercase();
    let combined = format!("{src}.{cat}");
    if combined.len() <= MAX_KEY_LEN {
        return combined;
    }
    let hash = &crate::crypto::sha256_hex(combined.as_bytes())[..8];
    let budget = MAX_KEY_LEN - 1 - hash.len();
    let src_budget = src.len().min(budget / 2);
    let cat_budget = budget.saturating_sub(src_budget).saturating_sub(1);
    // `safe_slug` produces ASCII-only slugs; truncate on char boundaries defensively to prevent panics.
    let src_part = truncate_at_char_boundary(&src, src_budget).trim_end_matches('-');
    let cat_part = truncate_at_char_boundary(&cat, cat_budget).trim_end_matches('-');
    format!("{src_part}.{cat_part}-{hash}")
}

struct CompileInputs {
    endpoints: Vec<crate::entities::export_endpoint::Model>,
    endpoint_slugs: HashMap<Uuid, String>,
    sources_by_group: HashMap<Uuid, Vec<(Uuid, String)>>,
    global_excl_ids: HashSet<Uuid>,
    legacy_excl_url_ids: HashSet<Uuid>,
    manual_excl_by_group: HashMap<Uuid, Vec<(String, bool)>>,
    excl_sources_by_group: HashMap<Uuid, Vec<Uuid>>,
    ep_group_map: HashMap<Uuid, Vec<Uuid>>,
    ep_excl_map: HashMap<Uuid, Vec<Uuid>>,
}

struct ExclusionCompileInputs {
    active_excl_ids: HashSet<Uuid>,
    global_excl_ids: HashSet<Uuid>,
    legacy_excl_url_ids: HashSet<Uuid>,
    manual_excl_by_group: HashMap<Uuid, Vec<(String, bool)>>,
    excl_sources_by_group: HashMap<Uuid, Vec<Uuid>>,
}

async fn load_exclusion_compile_inputs(
    db: &DatabaseConnection,
) -> Result<ExclusionCompileInputs, AppError> {
    let excl_groups = ExclusionGroup::find()
        .select_only()
        .column(exclusion_group::Column::Id)
        .column(exclusion_group::Column::IsGlobal)
        .column(exclusion_group::Column::SourceUrl)
        .filter(exclusion_group::Column::IsActive.eq(true))
        .into_tuple::<(Uuid, bool, Option<String>)>()
        .all(db)
        .await?;
    let excl_entries = ExclusionEntry::find()
        .select_only()
        .column(exclusion_entry::Column::ExclusionGroupId)
        .column(exclusion_entry::Column::Domain)
        .column(exclusion_entry::Column::MatchSubdomains)
        .into_tuple::<(Uuid, String, bool)>()
        .all(db)
        .await?;
    let excl_sources = ExclusionSource::find()
        .select_only()
        .column(exclusion_source::Column::Id)
        .column(exclusion_source::Column::ExclusionGroupId)
        .filter(exclusion_source::Column::IsActive.eq(true))
        .into_tuple::<(Uuid, Uuid)>()
        .all(db)
        .await?;

    let active_excl_ids: HashSet<Uuid> = excl_groups.iter().map(|(id, _, _)| *id).collect();
    let global_excl_ids: HashSet<Uuid> = excl_groups
        .iter()
        .filter(|(_, is_global, _)| *is_global)
        .map(|(id, _, _)| *id)
        .collect();
    let legacy_excl_url_ids: HashSet<Uuid> = excl_groups
        .iter()
        .filter(|(_, _, source_url)| source_url.is_some())
        .map(|(id, _, _)| *id)
        .collect();

    let mut manual_excl_by_group: HashMap<Uuid, Vec<(String, bool)>> = HashMap::new();
    for (group_id, domain, match_subdomains) in excl_entries {
        manual_excl_by_group
            .entry(group_id)
            .or_default()
            .push((domain, match_subdomains));
    }

    let mut excl_sources_by_group: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for (src_id, group_id) in excl_sources
        .into_iter()
        .filter(|(_, group_id)| active_excl_ids.contains(group_id))
    {
        excl_sources_by_group
            .entry(group_id)
            .or_default()
            .push(src_id);
    }

    Ok(ExclusionCompileInputs {
        active_excl_ids,
        global_excl_ids,
        legacy_excl_url_ids,
        manual_excl_by_group,
        excl_sources_by_group,
    })
}

async fn load_compile_inputs(db: &DatabaseConnection) -> Result<CompileInputs, AppError> {
    let active_group_ids: HashSet<Uuid> = ListGroup::find()
        .select_only()
        .column(list_group::Column::Id)
        .filter(list_group::Column::IsActive.eq(true))
        .into_tuple::<Uuid>()
        .all(db)
        .await?
        .into_iter()
        .collect();
    let sources = ListSource::find()
        .select_only()
        .column(list_source::Column::Id)
        .column(list_source::Column::GroupId)
        .column(list_source::Column::Name)
        .filter(list_source::Column::IsActive.eq(true))
        .into_tuple::<(Uuid, Uuid, String)>()
        .all(db)
        .await?;
    let excl = load_exclusion_compile_inputs(db).await?;
    let endpoints = ExportEndpoint::find().all(db).await?;
    let ep_groups = ExportEndpointGroup::find()
        .select_only()
        .column(export_endpoint_group::Column::EndpointId)
        .column(export_endpoint_group::Column::ListGroupId)
        .into_tuple::<(Uuid, Uuid)>()
        .all(db)
        .await?;
    let ep_excls = ExportEndpointExclusion::find()
        .select_only()
        .column(export_endpoint_exclusion::Column::EndpointId)
        .column(export_endpoint_exclusion::Column::ExclusionGroupId)
        .into_tuple::<(Uuid, Uuid)>()
        .all(db)
        .await?;

    let endpoint_slugs = unique_slugs(endpoints.iter().map(|ep| (ep.id, ep.name.as_str())));
    let sources_by_group = active_sources_by_group(&active_group_ids, sources);

    let mut ep_group_map: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for (endpoint_id, list_group_id) in ep_groups {
        ep_group_map
            .entry(endpoint_id)
            .or_default()
            .push(list_group_id);
    }

    let mut ep_excl_map: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for (endpoint_id, exclusion_group_id) in ep_excls
        .into_iter()
        .filter(|(_, exclusion_group_id)| excl.active_excl_ids.contains(exclusion_group_id))
    {
        ep_excl_map
            .entry(endpoint_id)
            .or_default()
            .push(exclusion_group_id);
    }

    Ok(CompileInputs {
        endpoints,
        endpoint_slugs,
        sources_by_group,
        global_excl_ids: excl.global_excl_ids,
        legacy_excl_url_ids: excl.legacy_excl_url_ids,
        manual_excl_by_group: excl.manual_excl_by_group,
        excl_sources_by_group: excl.excl_sources_by_group,
        ep_group_map,
        ep_excl_map,
    })
}

fn active_sources_by_group(
    active_group_ids: &HashSet<Uuid>,
    sources: Vec<(Uuid, Uuid, String)>,
) -> HashMap<Uuid, Vec<(Uuid, String)>> {
    let mut by_group: HashMap<_, Vec<_>> = HashMap::new();
    for (id, group_id, name) in sources
        .into_iter()
        .filter(|(_, group_id, _)| active_group_ids.contains(group_id))
    {
        by_group.entry(group_id).or_default().push((id, name));
    }
    by_group
}

struct CompileContext<'a> {
    sources_by_group: &'a HashMap<Uuid, Vec<(Uuid, String)>>,
    global_excl_ids: &'a HashSet<Uuid>,
    legacy_excl_url_ids: &'a HashSet<Uuid>,
    manual_excl_by_group: &'a HashMap<Uuid, Vec<(String, bool)>>,
    excl_sources_by_group: &'a HashMap<Uuid, Vec<Uuid>>,
    ep_group_map: &'a HashMap<Uuid, Vec<Uuid>>,
    ep_excl_map: &'a HashMap<Uuid, Vec<Uuid>>,
    source_blobs: &'a HashMap<Uuid, SourceDomainSnapshot>,
    exclusion_blobs: &'a HashMap<Uuid, ExclusionRemoteSnapshot>,
    exclusion_source_blobs: &'a HashMap<Uuid, ExclusionRemoteSnapshot>,
    serial: u32,
    generated_iso: &'a str,
    last_modified: time::OffsetDateTime,
    protected_suffixes: &'a BTreeSet<String>,
}

fn count_unique_source_domains(source_blobs: &HashMap<Uuid, SourceDomainSnapshot>) -> usize {
    let mut all_unique = HashSet::new();
    for snap in source_blobs.values() {
        for d in snap.exact.iter() {
            all_unique.insert(d.as_str());
        }
        for d in snap.wildcard.iter() {
            all_unique.insert(d.as_str());
        }
    }
    all_unique.len()
}

fn endpoint_exclusions(
    endpoint_id: Uuid,
    ctx: &CompileContext<'_>,
) -> (HashSet<String>, HashSet<String>) {
    let mut target_excl_ids = ctx.global_excl_ids.clone();
    if let Some(linked) = ctx.ep_excl_map.get(&endpoint_id) {
        target_excl_ids.extend(linked.iter().copied());
    }

    let mut exact_excl = HashSet::new();
    let mut sub_excl = HashSet::new();
    for excl_id in &target_excl_ids {
        let manual = ctx
            .manual_excl_by_group
            .get(excl_id)
            .into_iter()
            .flatten()
            .map(|(domain, scope)| (domain, scope));
        let legacy_remote = ctx
            .legacy_excl_url_ids
            .contains(excl_id)
            .then(|| ctx.exclusion_blobs.get(excl_id))
            .flatten()
            .or_else(|| ctx.exclusion_blobs.get(excl_id))
            .into_iter()
            .flat_map(|snap| &snap.domains);
        let multi_remote = ctx
            .excl_sources_by_group
            .get(excl_id)
            .into_iter()
            .flatten()
            .filter_map(|esrc_id| ctx.exclusion_source_blobs.get(esrc_id))
            .flat_map(|snap| &snap.domains);
        for (domain, match_subdomains) in manual.chain(legacy_remote).chain(multi_remote) {
            if is_exportable_domain(domain, ctx.protected_suffixes) {
                if *match_subdomains {
                    exact_excl.remove(domain);
                    sub_excl.insert(domain.clone());
                } else if !sub_excl.contains(domain) {
                    exact_excl.insert(domain.clone());
                }
            }
        }
    }
    (exact_excl, sub_excl)
}

fn build_compiled_endpoint(
    ep: crate::entities::export_endpoint::Model,
    slug: String,
    ctx: &CompileContext<'_>,
) -> CachedEndpoint {
    let (exact_excl, sub_excl) = endpoint_exclusions(ep.id, ctx);
    let mut candidate_exact: BTreeSet<&str> = BTreeSet::new();
    let mut candidate_wildcard: BTreeSet<&str> = BTreeSet::new();
    let mut rpz_exact: BTreeSet<&str> = BTreeSet::new();
    let mut rpz_wildcard: BTreeSet<&str> = BTreeSet::new();
    let mut generic: BTreeSet<&str> = BTreeSet::new();
    let mut categories = BTreeMap::<_, Vec<_>>::new();
    let group_ids = ctx.ep_group_map.get(&ep.id).cloned().unwrap_or_default();

    let linked_sources: Vec<(Uuid, &str)> = group_ids
        .iter()
        .filter_map(|gid| ctx.sources_by_group.get(gid))
        .flatten()
        .map(|(sid, name)| (*sid, name.as_str()))
        .collect();
    let source_slugs = unique_slugs(linked_sources.iter().copied());

    for (sid, _) in &linked_sources {
        let src_slug = source_slugs
            .get(sid)
            .cloned()
            .unwrap_or_else(|| "blocklist".to_owned());
        if let Some(snap) = ctx.source_blobs.get(sid) {
            if snap.categories.is_empty() {
                let category = categories.entry(src_slug).or_default();
                category.push(Arc::clone(&snap.exact));
                category.push(Arc::clone(&snap.wildcard));
            } else {
                for (cat_slug, domains) in snap.categories.iter() {
                    let key = compose_category_key(&src_slug, cat_slug);
                    categories.entry(key).or_default().push(Arc::clone(domains));
                }
            }
            candidate_exact.extend(snap.exact.iter().map(String::as_str));
            candidate_wildcard.extend(snap.wildcard.iter().map(String::as_str));
            rpz_exact.extend(snap.rpz_rules.exact.iter().map(String::as_str));
            rpz_wildcard.extend(snap.rpz_rules.wildcard.iter().map(String::as_str));
            generic.extend(
                snap.exact
                    .iter()
                    .filter(|domain| !snap.rpz_rules.exact.contains(*domain))
                    .map(String::as_str),
            );
            generic.extend(
                snap.wildcard
                    .iter()
                    .filter(|domain| !snap.rpz_rules.wildcard.contains(*domain))
                    .map(String::as_str),
            );
        } else {
            categories.entry(src_slug).or_default();
        }
    }

    let compiled_sets = compile_domain_sets_protected(
        &candidate_exact,
        &candidate_wildcard,
        &exact_excl,
        &sub_excl,
        ctx.protected_suffixes,
    );
    let rpz = Arc::new(compile_rpz(
        rpz_exact,
        rpz_wildcard,
        &generic,
        &exact_excl,
        &sub_excl,
        ctx.protected_suffixes,
    ));

    let allow_exceptions_arc = Arc::new(compiled_sets.allow_exceptions.clone());
    let compiled = CompiledEndpoint {
        endpoint_id: ep.id,
        name: ep.name,
        dedupe_subdomains_on_plain: ep.dedupe_subdomains_on_plain,
        include_header_comments: ep.include_header_comments,
        plain_domains: Arc::new(compiled_sets.plain_domains),
        recursive_domains: Arc::new(compiled_sets.recursive_domains),
        allow_exceptions: compiled_sets.allow_exceptions,
        excluded_count: compiled_sets.excluded_count,
        omitted_count: compiled_sets.omitted_count,
        serial: ctx.serial,
        generated_iso: ctx.generated_iso.to_owned(),
        revision: 1,
        last_modified: ctx.last_modified,
        rendered: HashMap::new(),
    };
    CachedEndpoint {
        compiled,
        allow_exceptions_arc,
        rpz,
        slug,
        categories,
        rendered_filtered: HashMap::new(),
        group_ids,
        active_exclusion_group_ids: ctx.ep_excl_map.get(&ep.id).cloned().unwrap_or_default(),
    }
}

#[derive(Clone, Debug, Default)]
struct CompiledRpz {
    exact: Vec<String>,
    wildcard: Vec<String>,
    exceptions: Vec<ExclusionRule>,
    count: usize,
    excluded_count: usize,
}

impl CompiledRpz {
    fn same_output(&self, other: &Self) -> bool {
        self.exact == other.exact
            && self.wildcard == other.wildcard
            && self.exceptions == other.exceptions
    }
}

fn compile_rpz<'a>(
    mut exact: BTreeSet<&'a str>,
    mut wildcard: BTreeSet<&'a str>,
    generic: &BTreeSet<&'a str>,
    exact_excl: &HashSet<String>,
    sub_excl: &HashSet<String>,
    protected: &BTreeSet<String>,
) -> CompiledRpz {
    exact.extend(generic.iter().copied());
    // RPZ wildcard records exclude their own apex, so only subtree exclusions remove them.
    wildcard.extend(generic.iter().copied());
    let valid = |domain: &str| is_exportable_domain(domain, protected);
    let mut omitted: HashSet<&'a str> = HashSet::new();
    exact.retain(|&domain| {
        valid(domain)
            && if is_domain_excluded(domain, exact_excl, sub_excl) {
                omitted.insert(domain);
                false
            } else {
                true
            }
    });
    wildcard.retain(|&domain| {
        valid(domain)
            && if sub_excl.contains(domain)
                || has_strict_ancestor(domain, |parent| sub_excl.contains(parent))
            {
                omitted.insert(domain);
                false
            } else {
                true
            }
    });
    let exceptions = build_exceptions(exact_excl, sub_excl, |dom| {
        wildcard.contains(dom) || has_strict_ancestor(dom, |parent| wildcard.contains(parent))
    });
    let unique_count = exact
        .union(&wildcard)
        .filter(|domain| !has_strict_ancestor(domain, |parent| wildcard.contains(parent)))
        .count();
    let exact: Vec<String> = exact
        .into_iter()
        .filter(|domain| !has_strict_ancestor(domain, |parent| wildcard.contains(parent)))
        .map(str::to_owned)
        .collect();
    let reduced_wildcard: Vec<String> = wildcard
        .iter()
        .filter(|&&domain| {
            exact_excl.contains(domain)
                || !has_strict_ancestor(domain, |parent| wildcard.contains(parent))
        })
        .copied()
        .map(str::to_owned)
        .collect();
    let excluded_count = omitted.len()
        + exceptions
            .iter()
            .filter(|rule| !omitted.contains(rule.domain.as_str()))
            .count();
    CompiledRpz {
        exact,
        wildcard: reduced_wildcard,
        exceptions,
        count: unique_count,
        excluded_count,
    }
}

/// Output of [`compile_domain_sets`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledDomainSets {
    /// Sorted unique domains after exclusions, retaining explicit children.
    pub plain_domains: Vec<String>,
    /// Sorted domains after exclusions and full parent-domain deduplication.
    pub recursive_domains: Vec<String>,
    /// Sorted exclusions beneath a retained recursive parent.
    pub allow_exceptions: Vec<ExclusionRule>,
    /// Number of unique domains omitted or bypassed in formats that support exceptions.
    pub excluded_count: usize,
    /// Number of unique candidate domains omitted by exclusions.
    pub omitted_count: usize,
}

/// Applies exact and subtree exclusions and compiles plain and recursive export rules.
#[must_use]
pub fn compile_domain_sets<S1, S2>(
    candidate_exact: &BTreeSet<String>,
    candidate_wildcard: &BTreeSet<String>,
    exact_exclusions: &HashSet<String, S1>,
    subdomain_exclusions: &HashSet<String, S2>,
) -> CompiledDomainSets
where
    S1: std::hash::BuildHasher,
    S2: std::hash::BuildHasher,
{
    let exact_refs: BTreeSet<&str> = candidate_exact.iter().map(String::as_str).collect();
    let wildcard_refs: BTreeSet<&str> = candidate_wildcard.iter().map(String::as_str).collect();
    compile_domain_sets_protected(
        &exact_refs,
        &wildcard_refs,
        exact_exclusions,
        subdomain_exclusions,
        &BTreeSet::new(),
    )
}

fn compile_domain_sets_protected<S1: std::hash::BuildHasher, S2: std::hash::BuildHasher>(
    candidate_exact: &BTreeSet<&str>,
    candidate_wildcard: &BTreeSet<&str>,
    exact_exclusions: &HashSet<String, S1>,
    subdomain_exclusions: &HashSet<String, S2>,
    protected: &BTreeSet<String>,
) -> CompiledDomainSets {
    let mut kept_all = Vec::new();
    let mut omitted = HashSet::new();

    for &dom in candidate_exact.union(candidate_wildcard) {
        if !is_exportable_domain(dom, protected) {
            continue;
        }
        if is_domain_excluded(dom, exact_exclusions, subdomain_exclusions) {
            omitted.insert(dom);
        } else {
            kept_all.push(dom);
        }
    }

    let kept_lookup: HashSet<&str> = kept_all.iter().copied().collect();
    let recursive_domains: Vec<_> = kept_all
        .iter()
        .copied()
        .filter(|dom| !has_strict_ancestor(dom, |parent| kept_lookup.contains(parent)))
        .map(str::to_owned)
        .collect();
    let recursive: HashSet<&str> = recursive_domains.iter().map(String::as_str).collect();
    let allow_exceptions = build_exceptions(exact_exclusions, subdomain_exclusions, |dom| {
        has_strict_ancestor(dom, |parent| recursive.contains(parent))
    });
    let excluded_count = omitted.len()
        + allow_exceptions
            .iter()
            .filter(|rule| !omitted.contains(rule.domain.as_str()))
            .count();

    CompiledDomainSets {
        plain_domains: kept_all.into_iter().map(str::to_owned).collect(),
        recursive_domains,
        allow_exceptions,
        excluded_count,
        omitted_count: omitted.len(),
    }
}

fn build_exceptions<S1: std::hash::BuildHasher, S2: std::hash::BuildHasher>(
    exact_exclusions: &HashSet<String, S1>,
    subdomain_exclusions: &HashSet<String, S2>,
    covers: impl Fn(&str) -> bool,
) -> Vec<ExclusionRule> {
    let mut exceptions: Vec<_> = subdomain_exclusions
        .iter()
        .chain(
            exact_exclusions
                .iter()
                .filter(|dom| !subdomain_exclusions.contains(*dom)),
        )
        .filter(|dom| covers(dom))
        .map(|dom| ExclusionRule {
            domain: dom.clone(),
            match_subdomains: subdomain_exclusions.contains(dom),
        })
        .collect();
    exceptions.sort_unstable_by(|a, b| a.domain.cmp(&b.domain));
    exceptions
}

/// Checks whether `domain` matches an exact exclusion or has an ancestor (or self) in `subdomain_exclusions`.
#[must_use]
pub fn is_domain_excluded<S1, S2>(
    domain: &str,
    exact_exclusions: &HashSet<String, S1>,
    subdomain_exclusions: &HashSet<String, S2>,
) -> bool
where
    S1: std::hash::BuildHasher,
    S2: std::hash::BuildHasher,
{
    exact_exclusions.contains(domain)
        || subdomain_exclusions.contains(domain)
        || has_strict_ancestor(domain, |parent| subdomain_exclusions.contains(parent))
}

fn has_strict_ancestor(domain: &str, contains: impl Fn(&str) -> bool) -> bool {
    strict_ancestors(domain).any(contains)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_omissions_and_native_exceptions_once_per_domain() {
        let compiled = compile_domain_sets(
            &BTreeSet::from([
                "direct.example.org".to_owned(),
                "exact.example.com".to_owned(),
                "nested.login.example.com".to_owned(),
            ]),
            &BTreeSet::from(["example.com".to_owned(), "direct.example.org".to_owned()]),
            &HashSet::from([
                "direct.example.org".to_owned(),
                "exact.example.com".to_owned(),
                "login.example.com".to_owned(),
                "unrelated.example.net".to_owned(),
            ]),
            &HashSet::from(["login.example.com".to_owned()]),
        );
        assert_eq!(compiled.plain_domains, ["example.com"]);
        assert_eq!(compiled.recursive_domains, ["example.com"]);
        assert_eq!(compiled.omitted_count, 3);
        assert_eq!(compiled.excluded_count, 4);
        assert_eq!(
            compiled.allow_exceptions,
            [
                ExclusionRule {
                    domain: "exact.example.com".to_owned(),
                    match_subdomains: false,
                },
                ExclusionRule {
                    domain: "login.example.com".to_owned(),
                    match_subdomains: true,
                },
            ]
        );
    }

    #[test]
    fn exclusions_and_deduplication_follow_wildcard_and_plain_semantics() {
        let exact = BTreeSet::from([
            "example.com".to_owned(),
            "ads.example.com".to_owned(),
            "sub.wild.example.org".to_owned(),
            "keep.allowed.example.net".to_owned(),
            "sub.blocked-root.example.test".to_owned(),
        ]);
        let wildcard = BTreeSet::from([
            "wild.example.org".to_owned(),
            "allowed.example.net".to_owned(),
        ]);
        let exact_excl = HashSet::from(["example.com".to_owned()]);
        let sub_excl = HashSet::from(["allowed.example.net".to_owned()]);

        let compiled = compile_domain_sets(&exact, &wildcard, &exact_excl, &sub_excl);

        // `example.com` had `match_subdomains = false`: `example.com` is removed, `ads.example.com` stays!
        assert!(!compiled.plain_domains.contains(&"example.com".to_owned()));
        assert!(
            compiled
                .plain_domains
                .contains(&"ads.example.com".to_owned())
        );

        // `allowed.example.net` had `match_subdomains = true`: both apex and `keep.allowed.example.net` are removed!
        assert!(
            !compiled
                .plain_domains
                .contains(&"allowed.example.net".to_owned())
        );
        assert!(
            !compiled
                .plain_domains
                .contains(&"keep.allowed.example.net".to_owned())
        );

        // Plain feeds retain the explicit child while recursive feeds fold it.
        assert!(
            compiled
                .plain_domains
                .contains(&"wild.example.org".to_owned())
        );
        assert!(
            compiled
                .plain_domains
                .contains(&"sub.wild.example.org".to_owned())
        );
        assert!(
            !compiled
                .recursive_domains
                .contains(&"sub.wild.example.org".to_owned())
        );

        assert_eq!(compiled.excluded_count, 3);

        // Check plain vs recursive parent deduplication on exact-only pairs (`parent.example.org` + `child.parent.example.org`).
        let exact_pair = BTreeSet::from([
            "parent.example.org".to_owned(),
            "child.parent.example.org".to_owned(),
        ]);
        let pair_compiled = compile_domain_sets(
            &exact_pair,
            &BTreeSet::new(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(
            pair_compiled.plain_domains,
            vec![
                "child.parent.example.org".to_owned(),
                "parent.example.org".to_owned()
            ]
        );
        assert_eq!(
            pair_compiled.recursive_domains,
            vec!["parent.example.org".to_owned()]
        );
    }

    #[test]
    fn compile_filters_reserved_and_protected_apexes_before_ancestor_deduplication() {
        let protected = BTreeSet::from([
            "shared.example.test".to_owned(),
            "zone.example.invalid".to_owned(),
        ]);
        let exact = BTreeSet::from([
            "shared.example.test".to_owned(),
            "node.localhost".to_owned(),
            "tenant.shared.example.test".to_owned(),
        ]);
        let wildcard = BTreeSet::from([
            "com".to_owned(),
            "shared.example.test".to_owned(),
            "tenant.zone.example.invalid".to_owned(),
            "zone.example.invalid".to_owned(),
            "example.test".to_owned(),
            "example.org".to_owned(),
            "example.net".to_owned(),
            "example.com".to_owned(),
        ]);
        let exact_refs: BTreeSet<&str> = exact.iter().map(String::as_str).collect();
        let wildcard_refs: BTreeSet<&str> = wildcard.iter().map(String::as_str).collect();
        let sets = compile_domain_sets_protected(
            &exact_refs,
            &wildcard_refs,
            &HashSet::new(),
            &HashSet::new(),
            &protected,
        );
        assert_eq!(
            sets.recursive_domains,
            [
                "example.com",
                "example.net",
                "example.org",
                "example.test",
                "tenant.zone.example.invalid",
            ]
        );
        assert!(
            sets.plain_domains
                .iter()
                .any(|domain| domain == "tenant.shared.example.test")
        );
        assert!(
            !sets
                .plain_domains
                .iter()
                .any(|domain| domain == "shared.example.test")
        );
    }

    #[test]
    fn rpz_apex_exclusion_keeps_the_native_wildcard() {
        let parent = "parent.example.org".to_owned();
        let solo_parent = "apex.example.net".to_owned();
        let solo_child = "child.apex.example.net".to_owned();
        let rpz = compile_rpz(
            BTreeSet::from([parent.as_str(), solo_parent.as_str(), solo_child.as_str()]),
            BTreeSet::from([parent.as_str()]),
            &BTreeSet::new(),
            &HashSet::from([parent.clone()]),
            &HashSet::new(),
            &BTreeSet::new(),
        );
        assert_eq!(rpz.exact, [solo_parent, solo_child]);
        assert_eq!(
            rpz.exceptions,
            [ExclusionRule {
                domain: parent.clone(),
                match_subdomains: false
            }]
        );
        assert_eq!(rpz.wildcard, [parent]);
        assert_eq!(rpz.excluded_count, 1);
        assert_eq!(rpz.count, 3);
    }

    #[test]
    fn rpz_wildcard_only_owner_emits_apex_only_passthrough() -> io::Result<()> {
        let domain = "wild.example.test".to_owned();
        let rpz = compile_rpz(
            BTreeSet::new(),
            BTreeSet::from([domain.as_str()]),
            &BTreeSet::new(),
            &HashSet::from([domain.clone()]),
            &HashSet::new(),
            &BTreeSet::new(),
        );
        let meta = RenderMetadata {
            endpoint_id: Uuid::nil(),
            endpoint_name: "apex exception",
            include_header_comments: false,
            serial: 1,
            generated_iso: "",
        };
        let feed = render_rpz(
            &rpz.exact,
            &rpz.wildcard,
            rpz.count,
            &rpz.exceptions,
            &meta,
            time::OffsetDateTime::UNIX_EPOCH,
        )?;
        let records: Vec<_> = feed
            .body_str()
            .lines()
            .filter(|line| line.contains(" CNAME "))
            .collect();
        assert_eq!(
            records,
            [
                "*.wild.example.test CNAME .",
                "wild.example.test CNAME rpz-passthru."
            ]
        );
        Ok(())
    }

    #[test]
    fn atomic_export_replaces_the_file_and_cleans_up_after_failed_rename() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("export.acl");
        write_file_atomic(&target, b"old.example.org\n")?;
        let mut previous = std::fs::File::open(&target)?;
        write_file_atomic(&target, b"new.example.org\n")?;
        assert_eq!(std::fs::read(&target)?, b"new.example.org\n");
        let mut old = String::new();
        std::io::Read::read_to_string(&mut previous, &mut old)?;
        assert_eq!(old, "old.example.org\n");

        let directory = dir.path().join("directory.acl");
        std::fs::create_dir(&directory)?;
        assert!(write_file_atomic(&directory, b"unused").is_err());
        assert!(directory.is_dir());
        assert_eq!(dir.path().read_dir()?.count(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn failed_recompile_keeps_dirty_flag_until_database_recovers()
    -> Result<(), Box<dyn std::error::Error>> {
        let db = crate::db::connect("sqlite::memory:").await?;
        let cache = DnsCache::new();
        let source = Uuid::new_v4();
        assert!(
            cache
                .set_source_snapshot(&db, source, vec!["new.example.org".to_owned()], vec![])
                .await
                .is_err()
        );
        assert!(cache.dirty_recompile.load(Ordering::Acquire));
        assert_eq!(cache.unique_cached_domains_count().await, 0);
        crate::db::run_migrations(&db).await?;
        cache.retry_dirty_recompile(&db).await?;
        assert!(!cache.dirty_recompile.load(Ordering::Acquire));
        assert_eq!(cache.unique_cached_domains_count().await, 1);
        Ok(())
    }

    #[test]
    fn compose_category_key_respects_ustar_limit_and_preserves_dot_separator() {
        assert_eq!(compose_category_key("ut1", "cat-game"), "ut1.cat-game");
        let long_src = "a".repeat(64);
        let long_cat_a = format!("{}a", "b".repeat(60));
        let long_cat_b = format!("{}b", "b".repeat(60));
        let key_a = compose_category_key(&long_src, &long_cat_a);
        let key_b = compose_category_key(&long_src, &long_cat_b);
        assert!(format!("{key_a}/domains").len() <= 100);
        assert!(format!("{key_b}/domains").len() <= 100);
        assert!(key_a.contains('.'));
        assert_ne!(key_a, key_b);
    }

    #[tokio::test]
    async fn filtered_squid_cache_reuses_entries_and_bounds_capacity()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep_id = Uuid::new_v4();
        let mut categories = BTreeMap::new();
        for i in 0..=MAX_FILTERED_CACHE_ENTRIES {
            categories.insert(
                format!("cat-{i}"),
                vec![Arc::new(vec![format!("d{i}.example.com")])],
            );
        }
        let plain = Arc::new(
            (0..=MAX_FILTERED_CACHE_ENTRIES)
                .map(|i| format!("d{i}.example.com"))
                .collect::<Vec<_>>(),
        );
        let compiled = CompiledEndpoint {
            endpoint_id: ep_id,
            name: "test".to_owned(),
            dedupe_subdomains_on_plain: false,
            include_header_comments: false,
            plain_domains: Arc::clone(&plain),
            recursive_domains: plain,
            allow_exceptions: Vec::new(),
            excluded_count: 0,
            omitted_count: 0,
            serial: 1,
            generated_iso: "2026-01-01T00:00:00Z".to_owned(),
            revision: 1,
            last_modified: time::macros::datetime!(2026-01-01 00:00:00 UTC),
            rendered: HashMap::new(),
        };
        let cache = DnsCache::new();
        cache.inner.write().await.compiled_endpoints.insert(
            ep_id,
            CachedEndpoint {
                compiled,
                allow_exceptions_arc: Arc::new(Vec::new()),
                rpz: Arc::new(CompiledRpz::default()),
                slug: "test".to_owned(),
                categories,
                rendered_filtered: HashMap::new(),
                group_ids: Vec::new(),
                active_exclusion_group_ids: Vec::new(),
            },
        );

        let (first, _) = cache
            .get_feed_download_filtered(
                ep_id,
                OutputFormat::Squid,
                FeedVariant::List { leading_dot: false },
                &["cat-0".to_owned()],
            )
            .await?
            .ok_or("missing endpoint")?;
        let (second, _) = cache
            .get_feed_download_filtered(
                ep_id,
                OutputFormat::Squid,
                FeedVariant::List { leading_dot: false },
                &["cat-0".to_owned()],
            )
            .await?
            .ok_or("missing endpoint")?;
        assert!(Arc::ptr_eq(&first, &second));

        for i in 1..=MAX_FILTERED_CACHE_ENTRIES {
            let _ = cache
                .get_feed_download_filtered(
                    ep_id,
                    OutputFormat::Squid,
                    FeedVariant::List { leading_dot: false },
                    &[format!("cat-{i}")],
                )
                .await?;
        }
        let guard = cache.inner.read().await;
        let len = guard
            .compiled_endpoints
            .get(&ep_id)
            .map_or(0, |ep| ep.rendered_filtered.len());
        assert!(len <= MAX_FILTERED_CACHE_ENTRIES);
        Ok(())
    }
}
