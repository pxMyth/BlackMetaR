use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use concord_common::OwnedTcp;
use concord_common::budget::DEFAULT_RESOURCE_LIMIT;
use concord_config::ConfigError;
use concord_config::general::{ControllerTlsInput, General};
use concord_config::net::listen_address;
use concord_platform::HomeDir;
use concord_tls::server::{Certs, ClientAuth, ServerOptions, TlsServer};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControllerEndpoints {
    pub https: Option<(String, ControllerTls)>,
    pub unix: Option<PathBuf>,
    pub pipe: Option<String>,
    pub doh: Option<String>,
}

impl ControllerEndpoints {
    pub fn listens(&self) -> bool {
        self.https.is_some() || self.unix.is_some() || self.pipe.is_some()
    }

    pub(crate) fn check(home: &HomeDir, general: &General) -> Result<Self, ConfigError> {
        let extra = &general.controller_listeners;
        let mut endpoints = Self::default();
        if !extra.https.is_empty() {
            require_secret(general, "external-controller-tls")?;
            if tcp_conflicts(&general.external_controller, &extra.https) {
                return Err(ConfigError::new(
                    "external-controller-tls: address overlaps external-controller",
                ));
            }
            endpoints.https = Some((extra.https.clone(), tls(home, &extra.tls)?));
        }
        if !extra.unix.is_empty() {
            require_secret(general, "external-controller-unix")?;
            let path = Path::new(&extra.unix);
            if path.file_name().is_none()
                || path.components().any(|part| part == Component::ParentDir)
            {
                return Err(ConfigError::new(
                    "external-controller-unix: invalid socket path",
                ));
            }
            endpoints.unix = Some(home.root().join(path));
        }
        if !extra.pipe.is_empty() {
            require_secret(general, "external-controller-pipe")?;
            let name = extra.pipe.strip_prefix(r"\\.\pipe\").unwrap_or_default();
            if name.is_empty() || name.contains(['\\', '/', '\0']) {
                return Err(ConfigError::new(
                    "external-controller-pipe: expected a local named pipe path",
                ));
            }
            if cfg!(windows) && HomeDir::process_is_elevated() {
                return Err(ConfigError::new(
                    "external-controller-pipe: unavailable in an elevated process",
                ));
            }
            endpoints.pipe = Some(extra.pipe.clone());
        }
        if !extra.doh.is_empty() {
            require_secret(general, "external-doh-server")?;
            if !valid_doh_path(&extra.doh) {
                return Err(ConfigError::new(
                    "external-doh-server: expected an absolute path that does not overlap an API route",
                ));
            }
            endpoints.doh = Some(extra.doh.clone());
        }
        Ok(endpoints)
    }
}

fn tcp_conflicts(plain: &str, https: &str) -> bool {
    match (listen_address(plain), listen_address(https)) {
        (Some(plain), Some(https)) => {
            plain.port() != 0
                && plain.port() == https.port()
                && (plain.ip() == https.ip()
                    || plain.ip().is_unspecified()
                    || https.ip().is_unspecified())
        }
        _ => plain == https,
    }
}

fn require_secret(general: &General, field: &str) -> Result<(), ConfigError> {
    if general.secret.is_empty() {
        return Err(ConfigError::new(format!(
            "{field}: a non-empty secret is required"
        )));
    }
    Ok(())
}

fn valid_doh_path(path: &str) -> bool {
    let Some(path) = path.strip_prefix('/') else {
        return false;
    };
    let first = path.split('/').next().unwrap_or_default();
    !matches!(
        first,
        "version"
            | "traffic"
            | "memory"
            | "logs"
            | "configs"
            | "proxies"
            | "group"
            | "rules"
            | "connections"
            | "providers"
            | "cache"
            | "dns"
            | "ui"
            | "restart"
            | "upgrade"
            | "debug"
            | "storage"
    ) && path.split('/').all(|part| {
        !part.is_empty()
            && !matches!(part, "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    })
}

#[derive(Clone)]
pub struct ControllerTls(Arc<TlsServer>);

impl ControllerTls {
    pub async fn accept(
        &self,
        socket: OwnedTcp,
    ) -> io::Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + use<>> {
        self.0.accept(socket).await
    }
}

impl fmt::Debug for ControllerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControllerTls").finish_non_exhaustive()
    }
}

impl PartialEq for ControllerTls {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ControllerTls {}

fn pem(home: &HomeDir, field: &str, value: &str) -> Result<Vec<u8>, ConfigError> {
    if value.trim_start().starts_with("-----BEGIN ") {
        return Ok(value.as_bytes().to_vec());
    }
    if value.is_empty() {
        return Err(ConfigError::new(format!(
            "tls.{field}: required for external-controller-tls"
        )));
    }
    home.read_bounded(value, DEFAULT_RESOURCE_LIMIT)
        .map_err(|err| ConfigError::new(format!("tls.{field}: {err}")))
}

fn tls(home: &HomeDir, input: &ControllerTlsInput) -> Result<ControllerTls, ConfigError> {
    if let Some(field) = input.invalid_field {
        return Err(ConfigError::new(format!("tls.{field}: expected a string")));
    }
    let certificate = pem(home, "certificate", &input.certificate)?;
    let key = pem(home, "private-key", &input.private_key)?;
    let ca = (!input.client_auth_cert.is_empty())
        .then(|| pem(home, "client-auth-cert", &input.client_auth_cert))
        .transpose()?;
    let client_auth = match input.client_auth_type.as_str() {
        "" | "none" if ca.is_none() => ClientAuth::None,
        "" | "none" | "require-and-verify" => ClientAuth::RequireAndVerify,
        "request" => ClientAuth::Request,
        "require-any" => ClientAuth::RequireAny,
        "verify-if-given" => ClientAuth::VerifyIfGiven,
        _ => {
            return Err(ConfigError::new(
                "tls.client-auth-type: unknown controller TLS client auth mode",
            ));
        }
    };
    let error = |err| ConfigError::new(format!("external-controller-tls: {err}"));
    let certs = Arc::new(Certs::new(&certificate, &key).map_err(error)?);
    let server = TlsServer::new(&ServerOptions {
        certs,
        client_auth,
        client_ca_pem: ca.as_deref(),
        alpn: vec![b"http/1.1".to_vec()],
    })
    .map_err(error)?;
    Ok(ControllerTls(Arc::new(server)))
}
