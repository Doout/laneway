use super::{
    State, load_manifest, platform_page,
    provisioner::{self, Job, JobStatus, Outcome},
    redirect, reply, reserve, valid_slug,
};
use anyhow::{Result, ensure};
use http_body_util::Full;
use hyper::{Response, StatusCode, body::Bytes};
use std::{collections::BTreeMap, fmt::Write as _};

#[derive(Clone, Copy, PartialEq)]
enum Status {
    Configured,
    Reserved,
    Staged,
    Stale,
    Queued,
    Provisioning,
    AwaitingDirectory,
    Failed,
}

impl Status {
    fn display(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Configured => (
                "configured",
                "Configured",
                "Listed in the active directory. Check the instance URL to verify availability.",
            ),
            Self::Reserved => (
                "pending",
                "Reserved",
                "Stage the instance on the host before activation.",
            ),
            Self::Staged => (
                "pending",
                "Staged",
                "The candidate is ready for an operator to review and activate.",
            ),
            Self::Stale => (
                "attention",
                "Review required",
                "The directory changed after staging. Review the candidate before activation.",
            ),
            Self::Queued => (
                "pending",
                "Queued",
                "Waiting for the provisioner to start. Refresh to check progress.",
            ),
            Self::Provisioning => (
                "pending",
                "Provisioning",
                "The provisioner is setting up this instance and checking HTTPS. Refresh to check progress.",
            ),
            Self::AwaitingDirectory => (
                "pending",
                "Awaiting update",
                "Setup finished but the instance is missing from the active directory. Refresh to check again.",
            ),
            Self::Failed => (
                "attention",
                "Failed",
                "Check the provisioner logs on the host before retrying.",
            ),
        }
    }
}

struct Entry {
    status: Status,
    discovery: bool,
    job: Option<JobStatus>,
}

impl Entry {
    fn new(status: Status) -> Self {
        Self {
            status,
            discovery: false,
            job: None,
        }
    }

    fn action(&self) -> Option<(&'static str, &'static str, &'static str)> {
        match (self.status, self.job) {
            (Status::Configured, Some(JobStatus::Ready)) => Some((
                "invite",
                "Generate setup link",
                "For the first administrator only. A new link revokes the previous one.",
            )),
            (Status::Failed, Some(JobStatus::Failed)) => Some((
                "retry",
                "Retry provisioning",
                "Retrying may briefly interrupt connections on this host.",
            )),
            _ => None,
        }
    }

    fn render(&self, html: &mut String, slug: &str, domain: &str) -> Result<()> {
        let host = format!("{slug}.{domain}");
        let (group, label, hint) = self.status.display();
        let source = if self.job.is_some() {
            "Provisioner"
        } else {
            "Directory"
        };
        write!(
            html,
            r##"<details class="entry" data-group="{group}" data-host="{host}">
          <summary class="columns">
            <span class="name"><svg class="icon"><use href="#cube"/></svg>{slug}</span>
            <span class="hostname">{host}</span>
            <span class="status">{label}</span>
            <svg class="caret"><use href="#chevron"/></svg>
          </summary>
          <div class="info"><div><strong>{source}</strong><p>{hint}</p></div><div class="endpoints">"##
        )?;
        if self.status == Status::Configured {
            endpoint(html, "Instance URL", &format!("https://{host}/"))?;
            if self.discovery {
                endpoint(
                    html,
                    "Discovery URL",
                    &format!("https://{host}/.well-known/laneway/bootstrap.json"),
                )?;
            }
        }
        if let Some((action, label, message)) = self.action() {
            write!(
                html,
                r#"<form method="post" action="/tenants" class="operation">
                <input type="hidden" name="action" value="{action}">
                <input type="hidden" name="slug" value="{slug}">
                <p>{message}</p><button>{label}</button>
            </form>"#
            )?;
        }
        html.push_str("</div></div></details>");
        Ok(())
    }
}

fn endpoint(html: &mut String, label: &str, url: &str) -> Result<()> {
    write!(
        html,
        r##"<div><strong>{label}</strong>
        <div class="endpoint"><a href="{url}" target="_blank" rel="noopener noreferrer">{url}<svg><use href="#open"/></svg></a>
        <button class="copy" type="button" hidden aria-label="Copy {label}">Copy</button></div></div>"##
    )?;
    Ok(())
}

struct Directory {
    domain: String,
    configured: usize,
    entries: BTreeMap<String, Entry>,
    offline: bool,
}

impl Directory {
    fn read(state: &State) -> Result<Self> {
        let (manifest, base) = load_manifest(&state.manifest)?;
        let mut entries = BTreeMap::new();
        let db = state.db()?;
        let mut query = db.prepare("SELECT slug, candidate_base FROM requests")?;
        for row in query.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })? {
            let (slug, staged) = row?;
            ensure!(valid_slug(&slug), "invalid platform record");
            let status = match staged {
                Some(hash) if hash == base => Status::Staged,
                Some(_) => Status::Stale,
                None => Status::Reserved,
            };
            entries.insert(slug, Entry::new(status));
        }
        let configured = manifest.tenants.len();
        for tenant in manifest.tenants {
            let mut entry = Entry::new(Status::Configured);
            entry.discovery = tenant.deployment.bootstrap_profile.is_some();
            entries.insert(tenant.slug, entry);
        }
        let mut directory = Self {
            domain: manifest.domain,
            configured,
            entries,
            offline: false,
        };
        if let Some(path) = &state.provisioner {
            match provisioner::call(path, "list", None) {
                Ok(Outcome::Jobs { jobs }) => directory.merge(jobs)?,
                _ => directory.offline = true,
            }
        }
        Ok(directory)
    }

    fn merge(&mut self, jobs: Vec<Job>) -> Result<()> {
        for Job { slug, status } in jobs {
            ensure!(valid_slug(&slug), "invalid job name");
            let entry = self
                .entries
                .entry(slug)
                .or_insert_with(|| Entry::new(Status::Queued));
            ensure!(entry.job.is_none(), "duplicate job");
            entry.job = Some(status);
            if entry.status != Status::Configured
                || matches!(status, JobStatus::Queued | JobStatus::Provisioning)
            {
                entry.status = match status {
                    JobStatus::Queued => Status::Queued,
                    JobStatus::Provisioning => Status::Provisioning,
                    JobStatus::Ready => Status::AwaitingDirectory,
                    JobStatus::Failed => Status::Failed,
                };
            }
        }
        Ok(())
    }
}

pub(super) fn directory(state: &State) -> Result<String> {
    let directory = Directory::read(state)?;
    let mut rows = String::new();
    for (slug, entry) in &directory.entries {
        entry.render(&mut rows, slug, &directory.domain)?;
    }
    if rows.is_empty() {
        rows.push_str(
            "<p class=empty>No instances yet. Add your first subdomain to get started.</p>",
        );
    }
    let (action, label, details) = if state.provisioner.is_some() {
        (
            "create",
            "Create instance",
            "Creates a separate network and checks HTTPS. The shared controller and relay restart during activation. This briefly interrupts other connections.",
        )
    } else {
        (
            "reserve",
            "Reserve name",
            "Reserves the subdomain for manual staging. An operator must activate the instance on the host.",
        )
    };
    let notice = if directory.offline {
        "Provisioner unavailable. The directory is visible, but jobs and actions are unavailable. Refresh to try again."
    } else if directory.configured >= 64 {
        "All 64 instance slots are in use."
    } else {
        ""
    };
    Ok(platform_page(include_str!("../platform.html"))
        .replace("<!-- entries -->", &rows)
        .replace("<!-- domain -->", &directory.domain)
        .replace("<!-- configured -->", &directory.configured.to_string())
        .replace("<!-- action -->", action)
        .replace("<!-- label -->", label)
        .replace("<!-- details -->", details)
        .replace("<!-- notice -->", notice)
        .replace(
            "<!-- disabled -->",
            if notice.is_empty() { "" } else { "disabled" },
        ))
}

fn result(status: StatusCode, title: &str, message: &str, content: &str) -> Response<Full<Bytes>> {
    reply(
        status,
        platform_page(include_str!("../platform_result.html"))
            .replace("<!-- title -->", title)
            .replace("<!-- message -->", message)
            .replace("<!-- content -->", content),
    )
}

pub(super) fn tenant_action(
    state: &State,
    action: &str,
    slug: &str,
) -> Result<Response<Full<Bytes>>> {
    if !valid_slug(slug) {
        return Ok(result(
            StatusCode::BAD_REQUEST,
            "Choose another subdomain",
            "Use lowercase letters, numbers and internal hyphens. The names admin, api, www and platform are reserved.",
            "",
        ));
    }
    let directory = Directory::read(state)?;
    let entry = directory.entries.get(slug);
    let available = entry.is_none() && directory.configured < 64;
    let outcome = match (&state.provisioner, action) {
        (None, "" | "reserve") if available && reserve(state, slug)? => return Ok(redirect("/")),
        (None, "" | "reserve") => Outcome::Conflict,
        (Some(_), _) if directory.offline => Outcome::Unavailable,
        (Some(path), "create" | "retry" | "invite") => {
            let allowed = if action == "create" {
                available
            } else {
                entry
                    .and_then(Entry::action)
                    .is_some_and(|(name, _, _)| name == action)
            };
            if allowed {
                provisioner::call(path, action, Some(slug)).unwrap_or(Outcome::Unavailable)
            } else {
                Outcome::Conflict
            }
        }
        _ => return Ok(reply(StatusCode::BAD_REQUEST, "Invalid instance action.")),
    };
    Ok(match outcome {
        Outcome::Accepted => redirect("/"),
        Outcome::Conflict => result(
            StatusCode::CONFLICT,
            "Action unavailable",
            "Check the subdomain, current status and available capacity before trying again.",
            "",
        ),
        Outcome::AlreadySetUp => result(
            StatusCode::CONFLICT,
            "Setup complete",
            "This instance already has an administrator.",
            "",
        ),
        Outcome::Invite { grant } if action == "invite" => {
            ensure!(
                grant.len() == 43
                    && grant
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
                "invalid administrator grant"
            );
            let (manifest, _) = load_manifest(&state.manifest)?;
            ensure!(
                manifest.domain == directory.domain
                    && manifest.tenants.iter().any(|t| t.slug == slug),
                "instance changed"
            );
            let link = format!("https://{slug}.{}/setup#invite={grant}", manifest.domain);
            result(
                StatusCode::OK,
                &format!("Set up {slug}"),
                "Send this link privately to the first administrator. It works once and expires in 10 minutes. Generating a new link revokes this one.",
                &format!(
                    r#"<div class="endpoint"><input aria-label="Setup link" readonly value="{link}"><button type="button" class="copy" hidden>Copy</button></div>"#
                ),
            )
        }
        _ => result(
            StatusCode::SERVICE_UNAVAILABLE,
            "Provisioner unavailable",
            "Refresh the directory to check the current status before trying again.",
            "",
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::init;
    use std::fs;

    fn fixture() -> (tempfile::TempDir, State) {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state");
        let manifest = root.path().join("manifest.json");
        init(&path).unwrap();
        fs::write(
            &manifest,
            r#"{
            "domain":"lane.example.com","public_listen":"127.0.0.1:443",
            "tenants":[{"slug":"acme","deployment":{
                "database":"/private/db","controller_https":"127.0.0.1:444",
                "controller_quic":"127.0.0.1:445","controller_certificate":"/private/cert",
                "controller_key":"/private/key","root_token":"/private/token",
                "issuer_chain":"/private/chain","issuer_key":"/private/issuer",
                "client_ca":"/private/ca","relay_config":"/private/relay",
                "bootstrap_profile":"/private/discovery"
            }}]
        }"#,
        )
        .unwrap();
        (root, State::open(&path, &manifest).unwrap())
    }

    #[test]
    fn configured_names_supersede_reservations_without_exposing_deployment_inputs() {
        let (_root, state) = fixture();
        let (_, base) = load_manifest(&state.manifest).unwrap();
        state
            .db()
            .unwrap()
            .execute(
                "INSERT INTO requests VALUES ('acme', NULL), ('old', 'stale'), ('new', ?1)",
                [base],
            )
            .unwrap();
        let html = directory(&state).unwrap();
        assert_eq!(html.matches("data-host=\"acme.").count(), 1);
        assert!(html.contains("1 of 64 instances configured"));
        assert!(html.contains("Review required") && html.contains("Staged"));
        assert!(html.contains("https://acme.lane.example.com/.well-known/laneway/bootstrap.json"));
        assert!(!html.contains("/private/") && !html.contains("Generate setup link"));
        assert_eq!(
            tenant_action(&state, "reserve", "acme").unwrap().status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            tenant_action(&state, "reserve", "studio").unwrap().status(),
            StatusCode::SEE_OTHER
        );
        assert!(directory(&state).unwrap().contains("Reserved"));
    }

    #[test]
    fn offline_worker_keeps_directory_visible_and_never_reserves_names() {
        let (root, mut state) = fixture();
        state.provisioner = Some(root.path().join("missing.sock"));
        let html = directory(&state).unwrap();
        assert!(html.contains("Provisioner unavailable") && html.contains("acme.lane.example.com"));
        assert_eq!(
            tenant_action(&state, "create", "studio").unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(
            !Directory::read(&state)
                .unwrap()
                .entries
                .contains_key("studio")
        );
    }

    #[test]
    fn only_ready_configured_jobs_can_issue_links_and_only_unconfigured_failures_can_retry() {
        let (_root, state) = fixture();
        let mut dir = Directory::read(&state).unwrap();
        let job = |slug: &str, status| Job {
            slug: slug.into(),
            status,
        };
        dir.merge(vec![
            job("acme", JobStatus::Ready),
            job("other", JobStatus::Ready),
            job("stuck", JobStatus::Failed),
            job("pending", JobStatus::Provisioning),
        ])
        .unwrap();
        assert_eq!(dir.entries["acme"].action().unwrap().0, "invite");
        assert_eq!(dir.entries["stuck"].action().unwrap().0, "retry");
        assert!(dir.entries["other"].action().is_none());
        assert!(dir.entries["pending"].action().is_none());
        assert!(dir.merge(vec![job("acme", JobStatus::Queued)]).is_err());
        assert!(dir.merge(vec![job("<script>", JobStatus::Ready)]).is_err());
        let mut dir = Directory::read(&state).unwrap();
        dir.merge(vec![job("acme", JobStatus::Failed)]).unwrap();
        assert!(dir.entries["acme"].action().is_none());
    }
}
