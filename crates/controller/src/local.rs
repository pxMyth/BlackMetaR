use super::Serving;

#[cfg(unix)]
pub(super) async fn open_unix(serving: &Serving) {
    let Some(path) = &serving.settings.endpoints.unix else {
        return;
    };
    match unix::Socket::bind(path) {
        Ok(socket) => {
            tracing::info!("Unix controller listening at: {}", path.display());
            let _: std::convert::Infallible = serving
                .run(
                    "external-controller-unix",
                    || socket.accept(),
                    super::no_handshake,
                    true,
                )
                .await;
        }
        Err(err) => tracing::error!("external-controller-unix: {err}"),
    }
}

#[cfg(not(unix))]
pub(super) async fn open_unix(serving: &Serving) {
    if serving.settings.endpoints.unix.is_some() {
        tracing::warn!("external-controller-unix: unavailable on this platform");
    }
}

#[cfg(windows)]
pub(super) async fn open_pipe(serving: &Serving) {
    let Some(name) = &serving.settings.endpoints.pipe else {
        return;
    };
    match pipe::Listener::bind(name) {
        Ok(listener) => {
            tracing::info!("Named pipe controller listening at: {name}");
            let _: std::convert::Infallible = serving
                .run(
                    "external-controller-pipe",
                    || listener.accept(),
                    super::no_handshake,
                    true,
                )
                .await;
        }
        Err(err) => tracing::error!("external-controller-pipe: {err}"),
    }
}

#[cfg(not(windows))]
pub(super) async fn open_pipe(serving: &Serving) {
    if serving.settings.endpoints.pipe.is_some() {
        tracing::warn!("external-controller-pipe: unavailable on this platform");
    }
}

#[cfg(unix)]
pub(super) mod unix {
    use std::fs::{self, Metadata};
    use std::io;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};

    use tokio::net::{UnixListener, UnixStream};

    pub(super) struct Socket {
        listener: UnixListener,
        path: PathBuf,
        identity: (u64, u64),
        uid: u32,
    }

    impl Socket {
        pub(super) fn bind(path: &Path) -> io::Result<Self> {
            let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
            let tail = path.file_name().ok_or_else(invalid)?;
            let parent = path.parent().ok_or_else(invalid)?.canonicalize()?;
            let uid = UnixStream::pair()?.0.peer_cred()?.uid();
            for (i, ancestor) in parent.ancestors().enumerate() {
                let meta = fs::symlink_metadata(ancestor)?;
                let mode = meta.mode();
                if !meta.is_dir()
                    || (meta.uid() != uid && meta.uid() != 0)
                    || (mode & 0o022 != 0 && (i == 0 || mode & 0o1000 == 0))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "socket parent must not be writable by other users",
                    ));
                }
            }
            let path = parent.join(tail);
            let listener = UnixListener::bind(&path)?;
            let identity = identity(&fs::symlink_metadata(&path)?);
            let bound = Self {
                listener,
                path,
                identity,
                uid,
            };
            fs::set_permissions(&bound.path, fs::Permissions::from_mode(0o600))?;
            Ok(bound)
        }

        pub(super) async fn accept(&self) -> io::Result<UnixStream> {
            let (socket, _) = self.listener.accept().await?;
            if socket.peer_cred()?.uid() != self.uid {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            Ok(socket)
        }
    }

    fn identity(meta: &Metadata) -> (u64, u64) {
        (meta.dev(), meta.ino())
    }

    impl Drop for Socket {
        fn drop(&mut self) {
            if fs::symlink_metadata(&self.path)
                .is_ok_and(|meta| meta.file_type().is_socket() && identity(&meta) == self.identity)
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        use tokio::net::UnixStream;

        use super::Socket;

        #[tokio::test]
        async fn a_socket_does_not_remove_existing_files_and_cleans_up_its_own_entry() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("controller.sock");
            fs::write(&path, b"keep").unwrap();
            assert!(Socket::bind(&path).is_err());
            assert_eq!(fs::read(&path).unwrap(), b"keep");
            fs::remove_file(&path).unwrap();

            let server = Socket::bind(&path).unwrap();
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
            let (_client, accepted) = tokio::join!(UnixStream::connect(&path), server.accept());
            accepted.unwrap();
            drop(server);
            assert!(!path.exists());
        }
    }
}

#[cfg(windows)]
mod pipe {
    use std::io;

    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use tokio::sync::Mutex;

    pub(super) struct Listener<'a> {
        name: &'a str,
        next: Mutex<NamedPipeServer>,
    }

    impl<'a> Listener<'a> {
        pub(super) fn bind(name: &'a str) -> io::Result<Self> {
            let next = Self::instance(name, true)?;
            Ok(Self {
                name,
                next: Mutex::new(next),
            })
        }

        fn instance(name: &str, first: bool) -> io::Result<NamedPipeServer> {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create(name)
        }

        pub(super) async fn accept(&self) -> io::Result<NamedPipeServer> {
            let mut current = self.next.lock().await;
            current.connect().await?;
            match Self::instance(self.name, false) {
                Ok(next) => Ok(std::mem::replace(&mut *current, next)),
                Err(err) => {
                    current.disconnect()?;
                    Err(err)
                }
            }
        }
    }
}
