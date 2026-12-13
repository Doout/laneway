use anyhow::{Context, Result, ensure};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

#[derive(Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum JobStatus {
    Queued,
    Provisioning,
    Ready,
    Failed,
}

#[derive(serde::Deserialize)]
pub(super) struct Job {
    pub(super) slug: String,
    pub(super) status: JobStatus,
}

#[derive(serde::Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(super) enum Outcome {
    Jobs { jobs: Vec<Job> },
    Accepted,
    Conflict,
    Unavailable,
    Invite { grant: String },
    AlreadySetUp,
}

pub(super) fn call(path: &Path, action: &str, slug: Option<&str>) -> Result<Outcome> {
    let mut socket = UnixStream::connect(path).context("connect to tenant provisioner")?;
    let timeout = Some(Duration::from_secs(4));
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)?;
    serde_json::to_writer(
        &mut socket,
        &serde_json::json!({ "action": action, "slug": slug }),
    )?;
    socket.write_all(b"\n")?;
    let mut line = Vec::new();
    BufReader::new(socket)
        .take(super::LIMIT + 1)
        .read_until(b'\n', &mut line)?;
    ensure!(
        line.ends_with(b"\n") && line.len() as u64 <= super::LIMIT,
        "invalid provisioner response"
    );
    Ok(serde_json::from_slice(&line)?)
}
