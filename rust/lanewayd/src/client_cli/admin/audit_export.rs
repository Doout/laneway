use super::{Client, Limit, print_json};
use anyhow::{Context, Result, ensure};
use clap::Args;
use laneway_protocol::Id;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{json, value::RawValue};
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Args)]
pub(crate) struct Options {
    #[arg(long, required_unless_present = "global", conflicts_with = "global")]
    network_id: Option<Id>,
    #[arg(long)]
    global: bool,
    #[arg(long)]
    out: PathBuf,
    #[command(flatten)]
    limit: Limit,
    #[arg(long)]
    action: Option<String>,
    #[arg(long)]
    actor_id: Option<Id>,
    /// Inclusive Unix timestamp in seconds.
    #[arg(long)]
    since: Option<u64>,
    /// Exclusive Unix timestamp in seconds.
    #[arg(long)]
    before: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    events: Vec<Box<RawValue>>,
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct Event {
    network_id: Option<String>,
    event_id: String,
    action: String,
    actor_kind: String,
    actor_id: Option<String>,
    created_at_unix_seconds: u64,
    #[serde(rename = "target_type")]
    _target_type: String,
    #[serde(rename = "details")]
    _details: Box<RawValue>,
}

#[derive(Default)]
struct Progress {
    previous: Option<(u64, String)>,
    digest: Sha256,
    count: u64,
}

impl Progress {
    fn append(
        &mut self,
        options: &Options,
        page: Page,
        mut out: impl Write,
    ) -> Result<Option<String>> {
        ensure!(
            page.events.len() <= usize::from(options.limit.limit),
            "oversized audit page"
        );
        if let Some(cursor) = &page.next_cursor {
            ensure!(
                !page.events.is_empty()
                    && !cursor.is_empty()
                    && cursor.len() <= 512
                    && cursor
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
                "invalid audit cursor"
            );
        }
        for raw in page.events {
            let event: Event = serde_json::from_str(raw.get())?;
            let network = event
                .network_id
                .as_deref()
                .map(str::parse::<Id>)
                .transpose()?;
            ensure!(
                options.global || (options.network_id.is_some() && network == options.network_id),
                "audit event outside requested network"
            );
            let actor = event
                .actor_id
                .as_deref()
                .map(str::parse::<Id>)
                .transpose()?;
            let identified = match event.actor_kind.as_str() {
                "administrator" | "node" | "service_principal" | "recovery_grant" => true,
                "system" | "legacy_unknown" | "unauthenticated" => false,
                _ => anyhow::bail!("unknown audit actor"),
            };
            ensure!(identified == actor.is_some(), "invalid audit actor");
            let time = event.created_at_unix_seconds;
            let key = (time, event.event_id.parse::<Id>()?.to_string());
            ensure!(
                self.previous.as_ref().is_none_or(|last| key < *last),
                "audit stream repeated or out of order"
            );
            self.previous = Some(key);
            if options.action.as_ref().is_some_and(|a| a != &event.action)
                || options.actor_id.is_some_and(|a| Some(a) != actor)
                || options.since.is_some_and(|t| time < t)
                || options.before.is_some_and(|t| time >= t)
            {
                continue;
            }
            // JSON strings escape CR and LF. Remove only whitespace between tokens,
            // preserving exact numeric literals in the controller's event details.
            let line = format!(
                "{{\"version\":1,\"event\":{}}}\n",
                raw.get().replace(['\r', '\n'], "")
            );
            out.write_all(line.as_bytes())?;
            self.digest.update(line.as_bytes());
            self.count += 1;
        }
        Ok(page.next_cursor)
    }
}

pub(super) async fn run(client: &Client, options: Options) -> Result<()> {
    ensure!(
        options
            .since
            .zip(options.before)
            .is_none_or(|(start, end)| start < end),
        "--since must precede --before"
    );
    let prefix = match options.network_id {
        Some(id) => format!("/v1/admin/networks/{id}"),
        None if options.global => "/v1/admin".into(),
        None => anyhow::bail!("choose --network-id or --global"),
    };
    let url = format!("{prefix}/audit/page?limit={}", options.limit.limit);
    let mut path = url.clone();
    let mut progress = Progress::default();
    let mut file = tempfile::NamedTempFile::new_in(options.out.parent().unwrap_or(Path::new(".")))?;
    loop {
        let page = client.request_as(Method::GET, &path, None).await?;
        let Some(cursor) = progress.append(&options, page, &mut file)? else {
            break;
        };
        let next = format!("{url}&cursor={cursor}");
        ensure!(next != path, "audit cursor did not advance");
        path = next;
    }
    file.as_file().sync_all()?;
    file.persist_noclobber(&options.out)
        .context("publish new audit file")?;
    print_json(
        &json!({"version":1,"events":progress.count,"sha256":hex::encode(progress.digest.finalize())}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn page(time: u64, net: &str) -> Result<Page> {
        let body = format!(
            r#"{{"events":[{{"event_id":"00000000000000000000000000000001","network_id":"{net}","actor_kind":"system","action":"test","target_type":"node","details":{{
        "large":12345678901234567890123456789}},"created_at_unix_seconds":{time}}}],"next_cursor":"next"}}"#
        );
        Ok(serde_json::from_str(&body)?)
    }

    #[test]
    fn export_preserves_numbers_and_checks_order_and_scope_before_filtering() -> Result<()> {
        let net = Id::new([4; 16])?;
        let options = Options {
            network_id: Some(net),
            global: false,
            out: PathBuf::new(),
            limit: Limit { limit: 1 },
            action: None,
            actor_id: None,
            since: Some(8),
            before: Some(9),
        };
        let mut state = Progress::default();
        let mut out = Vec::new();
        for t in [9, 8, 7] {
            assert_eq!(
                state
                    .append(&options, page(t, &net.to_string())?, &mut out)?
                    .as_deref(),
                Some("next")
            );
        }
        assert_eq!(state.count, 1);
        assert_eq!(std::str::from_utf8(&out)?.lines().count(), 1);
        assert!(std::str::from_utf8(&out)?.contains("12345678901234567890123456789"));
        assert!(
            state
                .append(&options, page(7, &net.to_string())?, &mut out)
                .is_err()
        );
        assert!(
            state
                .append(&options, page(6, &Id::new([5; 16])?.to_string())?, &mut out)
                .is_err()
        );
        assert_eq!(state.digest.finalize(), Sha256::digest(out));
        Ok(())
    }
}
