//! Project the node directory into displayable services. The general resolver
//! continues to accept older catalogs without service metadata.
use super::{Catalog, zone};
use anyhow::{Context, Result, ensure};
use laneway_protocol::Id;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
struct Listings {
    services: Vec<Service>,
}

#[derive(Deserialize)]
struct Service {
    name: String,
    host: String,
    resource_id: String,
    service_id: String,
    protocol: String,
    ports: Vec<Port>,
}

#[derive(Deserialize, Serialize)]
struct Port {
    first: u16,
    last: u16,
}

#[derive(Serialize)]
struct Entry<'a> {
    id: String,
    name: String,
    protocol: String,
    ports: Vec<Port>,
    addresses: &'a [IpAddr],
}

pub(crate) fn directory(bytes: &[u8], network: Id, node: Id) -> Result<serde_json::Value> {
    let catalog = Catalog::decode(bytes, network)?;
    let listings = serde_json::from_slice::<Listings>(bytes)?;
    let zone = zone(network);
    ensure!(
        catalog.records.contains_key(&format!("n-{node}.{zone}")),
        "missing local device"
    );
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for service in listings.services {
        let resource: Id = service.resource_id.parse()?;
        let id: Id = service.service_id.parse()?;
        ensure!(seen.insert((resource, id)), "duplicate service");
        let target = service
            .host
            .strip_prefix("n-")
            .and_then(|s| s.split_once('.'))
            .context("missing service target")?
            .0
            .parse::<Id>()?;
        ensure!(
            service.host == format!("n-{target}.{zone}"),
            "invalid service target"
        );
        let addresses = catalog
            .records
            .get(&service.host)
            .context("service target is missing")?;
        ensure!(
            !addresses.is_empty() && addresses.iter().all(|a| !a.is_loopback()),
            "invalid service address"
        );
        ensure!(
            !service.name.trim().is_empty()
                && service.name.len() <= 2048
                && !service.name.chars().any(|c| c.is_control()
                    || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')),
            "invalid service name"
        );
        let valid_ports = match service.protocol.as_str() {
            "tcp" | "udp" => {
                !service.ports.is_empty()
                    && service.ports.len() <= 256
                    && service
                        .ports
                        .iter()
                        .all(|p| p.first > 0 && p.first <= p.last)
            }
            "icmp" | "icmpv6" | "any" => service.ports.is_empty(),
            _ => false,
        };
        ensure!(valid_ports, "invalid service protocol or port range");
        entries.push(Entry {
            id: format!("{resource}-{id}"),
            name: service.name,
            protocol: service.protocol,
            ports: service.ports,
            addresses,
        });
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    ensure!(catalog.valid_until > now, "expired service directory");
    Ok(serde_json::json!({
        "network":network.to_string(), "device":node.to_string(),
        "expires":catalog.valid_until.min(now + 30), "services": entries
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_returns_named_services_with_visible_targets() -> Result<()> {
        let net = Id::new([1; 16])?;
        let me = Id::new([2; 16])?;
        let peer = Id::new([3; 16])?;
        let host = format!("n-{peer}.{}", zone(net));
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let input = json!({
            "network_id":net.to_string(), "zone":zone(net), "valid_until_unix_seconds":now+90,
            "records":[
                {"name":format!("n-{me}.{}", zone(net)), "addresses":["100.96.0.1"]},
                {"name":host, "addresses":["100.96.0.2","fd00::2"]},
                {"name":format!("alias.{}", zone(net)), "addresses":["100.96.0.2"]}
            ],
            "services":[{"name":"Studio / Files", "host":host, "resource_id":Id::new([4;16])?.to_string(),
                  "service_id":Id::new([5;16])?.to_string(), "protocol":"tcp", "ports":[{"first":445,"last":445}]}]
        });
        let read = |v: &serde_json::Value| directory(&serde_json::to_vec(v)?, net, me);
        let output = read(&input)?;
        assert_eq!(
            output["services"][0]["addresses"],
            json!(["100.96.0.2", "fd00::2"])
        );
        assert_eq!(output["services"][0]["name"], "Studio / Files");
        assert!(output["expires"].as_u64().unwrap() <= now + 31);
        assert!(!output.to_string().contains("100.96.0.1"));
        assert!(!output.to_string().contains("laneway.internal"));
        let mut duplicate = input.clone();
        duplicate["services"] = json!([input["services"][0], input["services"][0]]);
        assert!(read(&duplicate).is_err());
        let mut empty = input.clone();
        empty["services"] = json!([]);
        assert_eq!(read(&empty)?["services"], json!([]));
        for (field, bad) in [
            ("host", json!(format!("alias.{}", zone(net)))),
            ("host", json!("outside.example")),
            ("protocol", json!("https")),
            ("name", json!("Bad\nlabel")),
            ("ports", json!([{"first":9000,"last":8000}])),
            ("ports", json!([])),
        ] {
            let mut modified = input.clone();
            modified["services"][0][field] = bad;
            assert!(read(&modified).is_err(), "{field}");
        }
        let mut expired = input.clone();
        expired["valid_until_unix_seconds"] = json!(now);
        assert!(read(&expired).is_err());
        let bytes = serde_json::to_vec(&input)?;
        assert!(directory(&bytes, peer, me).is_err());
        assert!(directory(&bytes, net, Id::new([8; 16])?).is_err());
        Ok(())
    }
}
