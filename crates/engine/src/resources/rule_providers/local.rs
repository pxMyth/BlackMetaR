use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use concord_common::Refresh;
use concord_group::{CacheGuard, Payload};

use super::seven_zip;
use super::{RuleProvider, RuleProviders};
use crate::error::RuleLoadError;

impl RuleProviders {
    pub(super) async fn load_bundle(
        &self,
        provider: &RuleProvider,
        entry: String,
        mut gate: CacheGuard,
    ) -> Result<Refresh, RuleLoadError> {
        let (home, limit) = (self.home.clone(), provider.limit());
        let entry_for_read = entry.clone();
        let bundle = tokio::task::spawn_blocking(move || {
            seven_zip::read_bundle_entry(&home, &entry_for_read, limit)
        })
        .await?
        .map_err(|err| RuleLoadError::path(&provider.def, &entry)(std::io::Error::other(err)))?;
        let body = Payload::Read(bundle.bytes);
        let digest = body.sha256();
        let compiled = self.compiled_name(provider, &digest);
        let parsed = if *gate == Some(digest) {
            None
        } else {
            Some(
                self.parse(provider, Arc::new(body), compiled.clone())
                    .await?,
            )
        };
        let refresh = match parsed {
            None => {
                provider.set_unchanged(compiled, bundle.modified);
                Refresh::Unchanged
            }
            Some(parsed) => {
                self.publish(provider, parsed);
                self.keep_compiled(provider, compiled);
                provider.set_updated_at(bundle.modified.unwrap_or_else(SystemTime::now));
                self.route.moved();
                Refresh::Updated
            }
        };
        *gate = Some(digest);
        Ok(refresh)
    }

    pub(super) async fn try_bundle_locked(
        &self,
        provider: &RuleProvider,
        entry: &str,
        gate: CacheGuard,
    ) -> Result<Option<Refresh>, RuleLoadError> {
        if provider.updated_at().is_some() {
            return Ok(None);
        }
        match self.load_bundle(provider, entry.to_string(), gate).await {
            Ok(refresh) => Ok(Some(refresh)),
            Err(err) => {
                tracing::warn!(
                    "[Provider] {} bundle entry {} unavailable: {err}",
                    provider.def.name,
                    entry
                );
                Ok(None)
            }
        }
    }

    pub(super) async fn try_bundle(
        &self,
        provider: &RuleProvider,
        entry: Option<&str>,
    ) -> Result<Option<Refresh>, RuleLoadError> {
        let Some(entry) = entry else {
            return Ok(None);
        };
        let gate = provider.gate.clone().lock_owned().await;
        self.try_bundle_locked(provider, entry, gate).await
    }

    pub(super) async fn read_local(
        &self,
        provider: &RuleProvider,
        path: &Path,
    ) -> Result<(Payload, Option<SystemTime>), RuleLoadError> {
        let (home, limit, path) = (self.home.clone(), provider.limit(), path.to_path_buf());
        let (bytes, modified) =
            tokio::task::spawn_blocking(move || home.read_bounded_with_mtime(path, limit))
                .await?
                .map_err(RuleLoadError::from_io)?;
        Ok((Payload::Read(bytes), modified))
    }
}
