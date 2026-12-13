//! Closing the menu app closes the pipe and ends the foreground session.
use super::{
    bootstrap, connect,
    enrollment::RedeemTarget,
    profiles::{Credentials, Profile, Store},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use laneway_protocol::{Id, v1::EnrollmentClass};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[derive(clap::Subcommand)]
pub(super) enum Operation {
    Profiles,
    Join,
    Connect { domain: String },
    Services { domain: String },
}

pub(super) fn run(operation: Operation) -> Result<()> {
    // SAFETY: reads the process credentials only.
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "desktop sessions require an ordinary account"
    );
    match operation {
        Operation::Profiles => {
            let names = Store::from_environment().authorities()?;
            serde_json::to_writer(std::io::stdout().lock(), &names)?;
            Ok(())
        }
        Operation::Join => {
            let mut bytes = Zeroizing::new(Vec::new());
            std::io::stdin().take(2049).read_to_end(&mut bytes)?;
            let invite = parse(&bytes, now()?)?;
            super::runtime()?.block_on(join(invite))
        }
        Operation::Services { domain } => {
            ensure!(canonical(&domain), "invalid controller address");
            super::runtime()?.block_on(async {
                tokio::time::timeout(Duration::from_secs(10), services(&domain)).await?
            })
        }
        Operation::Connect { domain } => {
            ensure!(canonical(&domain), "invalid controller address");
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?
                .block_on(connect::desktop(domain))
        }
    }
}

async fn services(domain: &str) -> Result<()> {
    let saved = Store::from_environment()
        .load(domain)?
        .context("network is no longer saved")?;
    let metadata = bootstrap::fetch(domain).await?;
    saved.confirm_binding(&metadata)?;
    let tls = lanewayd_rs::TlsConfig {
        ca: saved.files.ca,
        certificate: saved.files.certificate,
        private_key: saved.files.private_key,
    };
    let directory = lanewayd_rs::rootless::private_services(
        &metadata.controller.config(),
        saved.profile.network_id.parse()?,
        saved.profile.node_id.parse()?,
        &tls,
    )
    .await?;
    serde_json::to_writer(std::io::stdout().lock(), &directory)?;
    Ok(())
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invitation<'a> {
    domain: &'a str,
    network: &'a str,
    service: &'a str,
    ca: &'a str,
    token: &'a str,
    expires: u64,
}

fn canonical(domain: &str) -> bool {
    bootstrap::discovery_url(domain)
        .is_ok_and(|url| url.origin().ascii_serialization() == format!("https://{domain}"))
}

impl Invitation<'_> {
    fn matches(&self, network: &str, service: &str, ca: &[u8], time: u64) -> bool {
        self.network == network
            && self.service == service
            && hex::encode(Sha256::digest(ca)) == self.ca
            && self.expires > time
    }
}

fn parse(bytes: &[u8], now: u64) -> Result<Invitation<'_>> {
    ensure!(bytes.len() <= 2048, "oversized invitation");
    let invite: Invitation<'_> =
        serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("invalid invitation"))?;
    ensure!(
        canonical(invite.domain)
            && invite.expires > now
            && invite.expires <= now.saturating_add(960)
            && invite.network.parse::<Id>().is_ok()
            && invite.service.parse::<Id>().is_ok()
            && invite.ca.len() == 64
            && invite.ca.bytes().all(|c| c.is_ascii_hexdigit())
            && invite.token.len() == 43
            && URL_SAFE_NO_PAD.decode(invite.token).is_ok(),
        "invalid or expired invitation"
    );
    Ok(invite)
}

async fn join(invite: Invitation<'_>) -> Result<()> {
    let store = Store::from_environment();
    let _lock = store.lock(invite.domain)?;
    ensure!(!store.exists(invite.domain)?, "already enrolled");
    let metadata = bootstrap::fetch(invite.domain).await?;
    let ca = metadata.trust.ca_pem.as_bytes();
    ensure!(
        invite.matches(
            &metadata.network_id,
            &metadata.controller.service_id,
            ca,
            now()?
        ),
        "the invitation no longer matches the controller"
    );
    let network = invite.network.parse()?;
    let service = invite.service.parse()?;
    let issued = RedeemTarget {
        endpoint: &metadata.controller.enrollment_endpoint,
        ca,
        server_name: &metadata.controller.server_name,
        network,
        service,
    }
    .redeem(invite.token, "", EnrollmentClass::RememberedUser)
    .await?;
    store.save(
        Profile::new(invite.domain, network, service, issued.node)?,
        Credentials {
            ca,
            certificate: &issued.certificate,
            private_key: issued.key.as_bytes(),
            wireguard_key: issued.wireguard.as_ref(),
        },
    )
}

fn owner_present() -> bool {
    let mut fd = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one live descriptor record, no blocking and no reads from the pipe.
    unsafe { libc::poll(&mut fd, 1, 0) == 0 }
}

pub(super) async fn owner_closed() {
    while owner_present() {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[derive(Deserialize)]
struct Status {
    running: bool,
    network_id: String,
    node_id: String,
    selected_path: String,
    selected_routes: Vec<String>,
    overlay_addresses: Vec<String>,
    product_version: String,
    controller: Lease,
}
#[derive(Deserialize)]
struct Lease {
    configuration_lease_expired: bool,
    configuration_lease_valid_until_unix_seconds: u64,
    certificate_not_after_unix_seconds: u64,
    certificate_renewal_needed: bool,
    identity_lease_expires_at_unix_seconds: u64,
}

impl Status {
    fn deadline(&self) -> u64 {
        let lease = &self.controller;
        let deadline = lease
            .configuration_lease_valid_until_unix_seconds
            .min(lease.certificate_not_after_unix_seconds);
        match lease.identity_lease_expires_at_unix_seconds {
            0 => deadline,
            expires => deadline.min(expires),
        }
    }

    fn current(&self, network: Id, node: Id, now: u64) -> bool {
        let lease = &self.controller;
        self.running
            && self.network_id == network.to_string()
            && self.node_id == node.to_string()
            && matches!(
                self.selected_path.as_str(),
                "direct" | "relay-quic" | "tcp-fallback"
            )
            && !lease.configuration_lease_expired
            && self.deadline() > now
    }
}

// This process creates a private socket for each session.
pub(super) async fn report(socket: PathBuf, network: Id, node: Id) {
    loop {
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            // Date the query before reading the socket. A request in flight at
            // sleep must not count as a fresh observation after wake.
            let observed = now()?;
            let client = super::local::client(&socket, Some(socket.clone()))?;
            let response = client
                .get("http://localhost/v1/status")
                .send()
                .await?
                .error_for_status()?;
            let status: Status =
                serde_json::from_slice(&super::admin::response_body(response).await?)?;
            ensure!(status.current(network, node, now()?), "inactive");
            Ok::<_, anyhow::Error>((observed, status))
        })
        .await;
        let message = if let Ok(Ok((observed, status))) = result {
            serde_json::json!({"path":status.selected_path,"routes":status.selected_routes.len(),
                "observed":observed, "until":status.deadline(), "version":status.product_version,
                "network": status.network_id, "device":status.node_id,
                "addresses":status.overlay_addresses, "prefixes":status.selected_routes,
                "configurationExpiry":status.controller.configuration_lease_valid_until_unix_seconds,
                "certificateExpiry":status.controller.certificate_not_after_unix_seconds,
                "renewalDue":status.controller.certificate_renewal_needed,
                "sessionExpiry":status.controller.identity_lease_expires_at_unix_seconds})
        } else {
            serde_json::json!({"path":"waiting"})
        };
        if writeln!(std::io::stdout().lock(), "{message}").is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_is_scoped_and_expires_before_redemption() {
        let network = "1".repeat(32);
        let service = "2".repeat(32);
        let body = serde_json::json!({
            "domain":"lane.example.org", "network":network, "service":service,
            "ca":hex::encode(Sha256::digest(b"trusted")), "expires":1000,
            "token": URL_SAFE_NO_PAD.encode([3u8;32])
        })
        .to_string();
        let invite = parse(body.as_bytes(), 100).unwrap();
        assert!(invite.matches(&network, &service, b"trusted", 999));
        assert!(!invite.matches(&network, &service, b"other", 999));
        assert!(!invite.matches(&service, &service, b"trusted", 999));
        assert!(!invite.matches(&network, &network, b"trusted", 999));
        assert!(!invite.matches(&network, &service, b"trusted", 1000));
        assert!(parse(body.as_bytes(), 1000).is_err());
        assert!(parse(body.as_bytes(), 0).is_err());
        for bad in [
            "user@lane.example.org",
            "127.0.0.1",
            "host/path",
            "other?host",
            "https://host",
            "host#frag",
        ] {
            assert!(parse(body.replace("lane.example.org", bad).as_bytes(), 100).is_err());
        }
    }

    #[test]
    fn online_requires_current_identity_policy_certificate_and_carrier() -> Result<()> {
        let net = Id::new([1; 16])?;
        let node = Id::new([2; 16])?;
        let mut status = Status {
            running: true,
            network_id: net.to_string(),
            node_id: node.to_string(),
            selected_path: "relay-quic".into(),
            selected_routes: vec![],
            overlay_addresses: vec![],
            product_version: "1.0".into(),
            controller: Lease {
                configuration_lease_expired: false,
                configuration_lease_valid_until_unix_seconds: 20,
                certificate_not_after_unix_seconds: 25,
                certificate_renewal_needed: false,
                identity_lease_expires_at_unix_seconds: 0,
            },
        };
        assert!(status.current(net, node, 19));
        assert!(!status.current(net, node, 20));
        assert!(!status.current(net, net, 19));
        status.controller.identity_lease_expires_at_unix_seconds = 19;
        assert!(!status.current(net, node, 19));
        status.controller.identity_lease_expires_at_unix_seconds = 0;
        status.controller.certificate_not_after_unix_seconds = 19;
        assert!(!status.current(net, node, 19));
        status.controller.certificate_not_after_unix_seconds = 25;
        status.controller.configuration_lease_expired = true;
        assert!(!status.current(net, node, 19));
        status.controller.configuration_lease_expired = false;
        status.selected_path = "disconnected".into();
        assert!(!status.current(net, node, 19));
        Ok(())
    }
}
