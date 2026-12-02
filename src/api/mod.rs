//! HTTP handlers for probes, identity, keys, groups, sources, exclusions, endpoints, and logs.

pub mod endpoints;
pub mod exclusions;
pub mod groups;
pub mod health;
pub mod keys;
pub mod logs_settings;
pub mod sources;
pub mod support;

pub use endpoints::{
    create_endpoint, delete_endpoint, get_endpoint, list_endpoints, preview_endpoint,
    reassign_endpoint_owner, rotate_endpoint_token, update_endpoint,
};
pub use exclusions::{
    add_exclusion_entries, create_exclusion, create_exclusion_source, delete_exclusion,
    delete_exclusion_entry, delete_exclusion_source, get_exclusion, get_exclusion_source,
    list_exclusion_entries, list_exclusion_sources, list_exclusions, refresh_exclusion,
    refresh_exclusion_source, update_exclusion, update_exclusion_source,
};
pub use groups::{create_group, delete_group, get_group, list_groups, refresh_group, update_group};
pub use health::{health_check, readiness_check};
pub use keys::{
    create_api_key, delete_api_key, get_key_secret, get_me, grant_key_permission, list_api_keys,
    list_key_permissions, revoke_key_permission, rotate_api_key, rotate_signing_secret,
    update_api_key,
};
pub use logs_settings::{get_settings, list_audit_logs, list_sync_logs};
pub use sources::{
    create_group_source, delete_source, get_source, list_group_sources, refresh_source,
    test_fetch_source, update_source,
};
