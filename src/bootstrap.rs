//! Local delivery of generated Master credentials before the database insert commits.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use simply_dns_list::{api, config, crypto};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Credentials {
    pub(super) api_key: String,
    pub(super) signing_secret: String,
}

pub(super) fn prepare(
    initial_key: Option<&str>,
    initial_secret: Option<&str>,
) -> Result<Credentials, Box<dyn std::error::Error>> {
    if let (Some(key), Some(secret)) = (initial_key, initial_secret) {
        return Ok(Credentials {
            api_key: key.to_owned(),
            signing_secret: secret.to_owned(),
        });
    }
    let destination = config::get_secret_or_env("MASTER_BOOTSTRAP_FILE")?
        .unwrap_or_else(|| "data/master-bootstrap.json".to_owned());
    prepare_file(Path::new(&destination), initial_key, initial_secret)
}

fn prepare_file(
    destination: &Path,
    initial_key: Option<&str>,
    initial_secret: Option<&str>,
) -> Result<Credentials, Box<dyn std::error::Error>> {
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let generated = Credentials {
        api_key: initial_key.map_or_else(api::support::generate_random_key, str::to_owned),
        signing_secret: initial_secret.map_or_else(crypto::generate_signing_secret, str::to_owned),
    };
    let mut pending = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer_pretty(pending.as_file_mut(), &generated)?;
    pending.write_all(b"\n")?;
    pending.as_file().sync_all()?;
    let credentials = match pending.persist_noclobber(destination) {
        Ok(_) => {
            tracing::info!("Generated Master credentials were written to the local bootstrap file");
            generated
        }
        Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => read_pending(destination)?,
        Err(err) => return Err(err.error.into()),
    };
    if initial_key.is_some_and(|key| key != credentials.api_key)
        || initial_secret.is_some_and(|secret| secret != credentials.signing_secret)
    {
        return Err(io::Error::other(
            "Configured Master credentials conflict with the bootstrap file",
        )
        .into());
    }
    Ok(credentials)
}

fn read_pending(destination: &Path) -> Result<Credentials, Box<dyn std::error::Error>> {
    let metadata = fs::symlink_metadata(destination)?;
    if !metadata.is_file() || metadata.len() > 1024 {
        return Err(io::Error::other("Invalid Master bootstrap file").into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(
                io::Error::other("Master bootstrap file must be private (mode 0600)").into(),
            );
        }
    }
    let raw = fs::read(destination)?;
    let credentials: Credentials = serde_json::from_slice(&raw)
        .map_err(|_| io::Error::other("Invalid Master bootstrap file contents"))?;
    config::validate_bootstrap_hex_secret("bootstrap api_key", Some(&credentials.api_key))?;
    config::validate_bootstrap_hex_secret(
        "bootstrap signing_secret",
        Some(&credentials.signing_secret),
    )?;
    Ok(credentials)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_bootstrap_file_is_reused_until_the_database_has_a_master()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("master.json");
        let initial = prepare_file(&path, None, None)?;
        let retry = prepare_file(&path, None, None)?;
        assert_eq!(initial.api_key, retry.api_key);
        assert_eq!(initial.signing_secret, retry.signing_secret);
        assert!(prepare_file(&path, Some("synthetic-conflict"), None).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path)?.permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        Ok(())
    }
}
