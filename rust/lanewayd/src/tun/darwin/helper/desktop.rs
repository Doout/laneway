//! A one-shot GUI authorization. No persistent listener, sudoers changes or passwords in the app.
use super::trusted_executable;
use anyhow::{Result, ensure};
use std::{
    fs::DirBuilder,
    io::ErrorKind,
    os::{
        fd::AsRawFd,
        unix::{
            fs::DirBuilderExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const RUNTIME: &str = "/Library/Application Support/Laneway/Mac/lanewayd-rs";

pub(super) fn installed() -> bool {
    std::env::current_exe().is_ok_and(|path| path == Path::new(RUNTIME))
}

pub(super) fn address(nonce: &str) -> Result<PathBuf> {
    ensure!(
        nonce.len() == 32 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid session"
    );
    Ok(PathBuf::from(format!(
        "/private/tmp/laneway-{nonce}/control"
    )))
}

struct Endpoint(PathBuf);

impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_dir(self.0.parent().expect("fixed directory"));
    }
}

fn root_peer(socket: &UnixStream) -> bool {
    let mut uid = u32::MAX;
    let mut gid = u32::MAX;
    // SAFETY: getpeereid writes two live uid_t/gid_t values for a borrowed socket.
    unsafe { libc::getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) == 0 && uid == 0 }
}

pub(super) fn authorize() -> Result<(UnixStream, Child)> {
    ensure!(
        trusted_executable(Path::new(RUNTIME))? == Path::new(RUNTIME),
        "untrusted Mac installation"
    );
    let mut random = [0u8; 16];
    getrandom::fill(&mut random)?;
    let nonce = hex::encode(random);
    let path = address(&nonce)?;
    DirBuilder::new()
        .mode(0o700)
        .create(path.parent().expect("fixed directory"))?;
    let endpoint = Endpoint(path);
    let listener = UnixListener::bind(&endpoint.0)?;
    listener.set_nonblocking(true)?;
    // Only a kernel PID and local random hex are interpolated. No controller or user input.
    let script = format!(
        r#"do shell script "exec '{RUNTIME}' --desktop-helper {} {nonce}" with administrator privileges"#,
        std::process::id()
    );
    let mut child = Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(90);
    let accepted = (|| loop {
        ensure!(
            child.try_wait()?.is_none(),
            "network authorization cancelled"
        );
        let mut pipe = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the application owns the write end of this pipe. EOF cancels setup.
        ensure!(
            unsafe { libc::poll(&mut pipe, 1, 0) } == 0 && Instant::now() < deadline,
            "session cancelled"
        );
        match listener.accept() {
            Ok((socket, _)) => {
                ensure!(root_peer(&socket), "unexpected helper identity");
                return Ok(socket);
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(error) => return Err(error.into()),
        }
    })();
    if accepted.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    Ok((accepted?, child))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_paths_are_fixed_and_local_peers_have_no_privilege() -> Result<()> {
        for nonce in ["", "../evil", &"f".repeat(33), &"/".repeat(32)] {
            assert!(address(nonce).is_err());
        }
        assert!(address(&"a".repeat(32))?.starts_with("/private/tmp"));
        let (stream, _other) = UnixStream::pair()?;
        // SAFETY: reads this process's credentials only.
        if unsafe { libc::geteuid() } != 0 {
            assert!(!root_peer(&stream));
        }
        Ok(())
    }
}
