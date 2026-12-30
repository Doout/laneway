//! Enforce device limits at receivers and relays too. For a limited source,
//! a manual allow must ALSO match a selected grant. A deny remains a deny.
use super::*;
use laneway_protocol::{policy::prefix_from_wire, v1::PortRange};

pub(in crate::enrollment) fn limits_present(tx: &Transaction<'_>, net: Id) -> Result<bool> {
    Ok(crate::schema::supports_device_limits(tx)?
        && tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM device_access_limits WHERE network_id=?)",
            [net.as_bytes()],
            |r| r.get(0),
        )?)
}

pub(in crate::enrollment) fn restrict_manual(
    tx: &Transaction<'_>,
    net: Id,
    now: i64,
    peers: &[NodePeer],
    routes: &RouteSnapshot,
    policy: &mut PolicySnapshot,
) -> Result<()> {
    if !policy
        .rules
        .iter()
        .any(|r| r.action == PolicyAction::Accept as i32)
        || !limits_present(tx, net)?
    {
        return Ok(());
    }
    ensure!(
        policy.default_action == PolicyAction::Deny as i32,
        "expected default deny"
    );
    let mut stmt = tx.prepare(
        "SELECT n.id,n.user_id,d.grant_ids FROM device_access_limits d JOIN nodes n ON n.id=d.node_id
         WHERE d.network_id=? AND n.revoked_at IS NULL AND (n.lease_expires_at IS NULL OR n.lease_expires_at>?)
         ORDER BY n.user_id,n.id")?;
    let mut rows = stmt.query((net.as_bytes(), now))?;
    let mut limited = BTreeSet::new();
    let mut owners = Vec::new();
    while let Some(row) = rows.next()? {
        let node = read_id(row, 0)?;
        let user = read_id(row, 1)?;
        limited.insert(node.as_bytes().to_vec());
        // Empty selections need only the deny, even for owners with many grants.
        if row.get_ref(2)?.as_str()? != "[]" && owners.last().is_none_or(|(id, _)| *id != user) {
            owners.push((user, node));
        }
    }
    if limited.is_empty() {
        return Ok(());
    }
    // Reuse the exact grant, membership, route and service validation used
    // for client snapshots. Work once per owner, including sibling devices.
    let mut grants = Vec::new();
    let mut budget = DEFAULT_MAX_CONTROL_PAYLOAD;
    for (user, node) in owners {
        let mut snapshot = PolicySnapshot {
            network_id: policy.network_id.clone(),
            configuration_epoch: policy.configuration_epoch,
            default_action: policy.default_action,
            rules: Vec::new(),
        };
        apply(tx, (net, node), user, now, peers, routes, &mut snapshot)?;
        for rule in snapshot.rules {
            if rule.action != PolicyAction::Accept as i32 {
                continue;
            }
            let mut selector = rule.selector.expect("managed selector");
            selector.source_node_ids.retain(|id| limited.contains(id));
            if !selector.source_node_ids.is_empty() {
                budget = budget
                    .checked_sub(selector.encoded_len())
                    .ok_or_else(|| anyhow::anyhow!("device policy too large"))?;
                grants.push((user, rule.rule_id, selector));
            }
        }
    }
    policy
        .rules
        .sort_unstable_by(|a, b| (a.priority, &a.rule_id).cmp(&(b.priority, &b.rule_id)));
    let mut bytes = 0;
    let mut output = Vec::new();
    let mut emit = |mut rule: PolicyRule| -> Result<()> {
        rule.priority = u32::try_from(output.len())?;
        bytes += rule.encoded_len() + 8;
        ensure!(
            output.len() < 4096 && bytes <= DEFAULT_MAX_CONTROL_PAYLOAD,
            "device policy exceeds snapshot bounds"
        );
        output.push(rule);
        Ok(())
    };
    for mut rule in std::mem::take(&mut policy.rules) {
        if rule.action == PolicyAction::Accept as i32 {
            let original = rule.selector.as_mut().expect("validated manual selector");
            let mut restricted = original.clone();
            if restricted.source_node_ids.is_empty() {
                restricted.source_node_ids = limited.iter().cloned().collect();
            } else {
                restricted.source_node_ids.retain(|id| limited.contains(id));
            }
            if !restricted.source_node_ids.is_empty() {
                for (owner, id, grant) in &grants {
                    if let Some(selector) = intersection(&restricted, grant)? {
                        emit(derived(
                            &rule.rule_id,
                            owner.as_bytes(),
                            id,
                            PolicyAction::Accept,
                            selector,
                        ))?;
                    }
                }
                // Stop this first matching manual rule from falling through to
                // either its unrestricted form or a later, broader allow.
                emit(derived(
                    &rule.rule_id,
                    &[],
                    &[],
                    PolicyAction::Deny,
                    restricted,
                ))?;
            }
        }
        emit(rule)?;
    }
    policy.rules = output;
    CompiledPolicy::compile(policy.clone(), net, policy.configuration_epoch)?;
    Ok(())
}

fn derived(
    rule: &[u8],
    owner: &[u8],
    grant: &[u8],
    action: PolicyAction,
    selector: TrafficSelector,
) -> PolicyRule {
    let mut hash = Sha256::new();
    hash.update(b"laneway-device-access-v1:");
    hash.update(rule);
    hash.update(owner);
    hash.update(grant);
    PolicyRule {
        rule_id: hash.finalize()[..16].to_vec(),
        priority: 0,
        action: action as i32,
        selector: Some(selector),
        description: "Device access limit".into(),
    }
}

// Managed grants have exact source and destination IDs, no source prefix,
// and at least one destination prefix. Preserve every manual constraint.
fn intersection(
    manual: &TrafficSelector,
    grant: &TrafficSelector,
) -> Result<Option<TrafficSelector>> {
    let mut result = grant.clone();
    result
        .source_node_ids
        .retain(|id| manual.source_node_ids.contains(id));
    if result.source_node_ids.is_empty() {
        return Ok(None);
    }
    result.source_prefixes = manual.source_prefixes.clone();
    if !manual.destination_node_ids.is_empty() {
        result
            .destination_node_ids
            .retain(|id| manual.destination_node_ids.contains(id));
        if result.destination_node_ids.is_empty() {
            return Ok(None);
        }
    }
    if manual.ip_protocol != IpProtocol::Any as i32 {
        if grant.ip_protocol != IpProtocol::Any as i32 && manual.ip_protocol != grant.ip_protocol {
            return Ok(None);
        }
        result.ip_protocol = manual.ip_protocol;
    }
    if !manual.destination_prefixes.is_empty() {
        result.destination_prefixes.clear();
        for a in &manual.destination_prefixes {
            let first = prefix_from_wire(a.clone())?;
            for b in &grant.destination_prefixes {
                let second = prefix_from_wire(b.clone())?;
                if first.contains(&second.addr()) && first.prefix_len() <= second.prefix_len() {
                    result.destination_prefixes.push(b.clone());
                } else if second.contains(&first.addr())
                    && second.prefix_len() <= first.prefix_len()
                {
                    result.destination_prefixes.push(a.clone());
                }
                ensure!(
                    result.destination_prefixes.len() <= 16384,
                    "device prefix limit exceeded"
                );
            }
        }
        if result.destination_prefixes.is_empty() {
            return Ok(None);
        }
    }
    if grant.destination_ports.is_empty() {
        result.destination_ports = manual.destination_ports.clone();
    } else if !manual.destination_ports.is_empty() {
        result.destination_ports.clear();
        for a in &manual.destination_ports {
            for b in &grant.destination_ports {
                let first = a.first.max(b.first);
                let last = a.last.min(b.last);
                if first <= last {
                    ensure!(
                        result.destination_ports.len() < 16384,
                        "device port limit exceeded"
                    );
                    result.destination_ports.push(PortRange { first, last });
                }
            }
        }
        if result.destination_ports.is_empty() {
            return Ok(None);
        }
    }
    Ok(Some(result))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use laneway_protocol::policy::Packet;

    #[test]
    fn device_limits_survive_manual_allows_and_do_not_change_siblings_or_override_denies()
    -> Result<()> {
        let mut db = rusqlite::Connection::open_in_memory()?;
        let tx = db.transaction()?;
        crate::schema::initialize(&tx, 1)?;
        let net = Id::new([1; 16])?;
        let owner = Id::new([2; 16])?;
        let team = Id::new([3; 16])?;
        let laptop = Id::new([4; 16])?;
        let phone = Id::new([5; 16])?;
        let server = Id::new([6; 16])?;
        let grant = Id::new([7; 16])?;
        let exit = Id::new([8; 16])?;
        tx.execute(
            "INSERT INTO networks(id,name,ipv4_address,ipv4_prefix_length,created_at)
            VALUES(?,'home',x'0a000000',24,1)",
            [net.as_bytes()],
        )?;
        tx.execute(
            "INSERT INTO access_users(id,network_id,name,created_at,updated_at)
            VALUES(?,?,'owner',1,1)",
            (owner.as_bytes(), net.as_bytes()),
        )?;
        tx.execute(
            "INSERT INTO access_teams(id,network_id,name,created_at,updated_at)
            VALUES(?,?,'team',1,1)",
            (team.as_bytes(), net.as_bytes()),
        )?;
        tx.execute(
            "INSERT INTO access_team_members(network_id,user_id,team_id,created_at)
            VALUES(?,?,?,1)",
            (net.as_bytes(), owner.as_bytes(), team.as_bytes()),
        )?;
        let mut peers = Vec::new();
        for (id, name, user, ip) in [
            (laptop, "laptop", Some(owner.as_bytes()), 1),
            (phone, "phone", Some(owner.as_bytes()), 2),
            (server, "server", None, 3),
        ] {
            tx.execute(
                "INSERT INTO nodes(id,network_id,user_id,name,created_at)
                VALUES(?,?,?,?,1)",
                (id.as_bytes(), net.as_bytes(), user, name),
            )?;
            peers.push(NodePeer {
                node_id: id.as_bytes().to_vec(),
                overlay_addresses: vec![vec![10, 0, 0, ip]],
                ..Default::default()
            });
        }
        tx.execute("INSERT INTO access_grants(id,network_id,subject_kind,team_id,target_kind,node_id,created_at)
            VALUES(?,?,'team',?,'node',?,1)",(grant.as_bytes(),net.as_bytes(),team.as_bytes(),server.as_bytes()))?;
        tx.execute("INSERT INTO access_grants(id,network_id,subject_kind,user_id,target_kind,node_id,created_at)
            VALUES(?,?,'user',?,'exit',?,1)",(exit.as_bytes(),net.as_bytes(),owner.as_bytes(),server.as_bytes()))?;
        let routes = RouteSnapshot {
            network_id: net.as_bytes().to_vec(),
            configuration_epoch: 1,
            routes: vec![Route {
                kind: RouteKind::Exit as i32,
                via_node_id: server.as_bytes().to_vec(),
                ..Default::default()
            }],
        };
        let rule = |id, action: PolicyAction, ports: Vec<PortRange>| PolicyRule {
            rule_id: vec![id; 16],
            priority: 0,
            action: action as i32,
            selector: Some(TrafficSelector {
                ip_protocol: IpProtocol::Any as i32,
                destination_ports: ports,
                ..Default::default()
            }),
            ..Default::default()
        };
        let base = PolicySnapshot {
            network_id: net.as_bytes().to_vec(),
            configuration_epoch: 1,
            default_action: PolicyAction::Deny as i32,
            rules: vec![
                rule(
                    10,
                    PolicyAction::Deny,
                    vec![PortRange {
                        first: 22,
                        last: 22,
                    }],
                ),
                rule(11, PolicyAction::Accept, vec![]),
            ],
        };
        let evaluate = |source: Id,
                        via_receiver: bool,
                        port: u16,
                        destination: &str|
         -> Result<(bool, bool)> {
            let mut snapshot = base.clone();
            let mut exits = vec![];
            if via_receiver {
                restrict_manual(&tx, net, 10, &peers, &routes, &mut snapshot)?;
            } else {
                exits = apply(
                    &tx,
                    (net, source),
                    owner,
                    10,
                    &peers,
                    &routes,
                    &mut snapshot,
                )?;
            }
            let packet = Packet {
                source: "10.0.0.1".parse()?,
                destination: destination.parse()?,
                protocol: 6,
                destination_port: Some(port),
            };
            let (allowed, _) = CompiledPolicy::compile(snapshot, net, 1)?.evaluate(
                source,
                server,
                packet,
                |_, _| {},
            );
            Ok((allowed, !exits.is_empty()))
        };
        tx.execute(
            "INSERT INTO device_access_limits(network_id,node_id,grant_ids) VALUES(?,?,'[]')",
            (net.as_bytes(), laptop.as_bytes()),
        )?;
        assert_eq!(evaluate(laptop, false, 443, "10.0.0.3")?, (false, false));
        assert!(!evaluate(laptop, true, 443, "10.0.0.3")?.0);
        assert_eq!(evaluate(phone, false, 443, "10.0.0.3")?, (true, true));
        assert!(evaluate(phone, true, 443, "10.0.0.3")?.0);
        tx.execute(
            "UPDATE device_access_limits SET grant_ids=json_array(?)",
            [grant.to_string()],
        )?;
        assert_eq!(evaluate(laptop, false, 443, "10.0.0.3")?, (true, false));
        assert!(evaluate(laptop, true, 443, "10.0.0.3")?.0);
        assert!(!evaluate(laptop, true, 22, "10.0.0.3")?.0);
        for receiver in [false, true] {
            assert!(!evaluate(laptop, receiver, 443, "192.0.2.1")?.0);
        }
        tx.execute("DELETE FROM access_team_members", [])?;
        assert!(!evaluate(laptop, true, 443, "10.0.0.3")?.0);
        assert!(!evaluate(laptop, false, 443, "10.0.0.3")?.0);
        tx.execute(
            "UPDATE device_access_limits SET grant_ids=json_array(?)",
            [exit.to_string()],
        )?;
        assert_eq!(evaluate(laptop, false, 443, "192.0.2.1")?, (true, true));
        tx.execute("UPDATE access_users SET enabled=0", [])?;
        assert_eq!(evaluate(laptop, false, 443, "192.0.2.1")?, (false, false));
        assert!(!evaluate(laptop, true, 443, "192.0.2.1")?.0);
        Ok(())
    }

    #[test]
    fn service_intersection_keeps_only_common_hosts_protocol_and_ports() -> Result<()> {
        let selector = |protocol: IpProtocol, bits, first, last| TrafficSelector {
            source_node_ids: vec![vec![1; 16]],
            destination_node_ids: vec![vec![2; 16]],
            destination_prefixes: vec![IpPrefix {
                address: vec![10, 0, 0, 0],
                prefix_length: bits,
            }],
            ip_protocol: protocol as i32,
            destination_ports: vec![PortRange { first, last }],
            ..Default::default()
        };
        let manual = selector(IpProtocol::Any, 24, 22, 445);
        let named = selector(IpProtocol::Tcp, 32, 443, 8000);
        let result = intersection(&manual, &named)?.unwrap();
        assert_eq!(result, selector(IpProtocol::Tcp, 32, 443, 445));
        assert!(intersection(&selector(IpProtocol::Udp, 24, 22, 445), &named)?.is_none());
        assert!(intersection(&selector(IpProtocol::Tcp, 24, 22, 80), &named)?.is_none());
        Ok(())
    }
}
