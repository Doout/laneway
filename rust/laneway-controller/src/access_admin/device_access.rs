//! A missing row follows the owner. A present row is an allowlist, even when empty.
use super::{AccessError, subjects::Editor};
use anyhow::{Result, ensure};
use laneway_protocol::Id;
use rusqlite::{OptionalExtension, Transaction};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAccess {
    inherit: bool,
    grant_ids: Vec<String>,
}

pub(crate) fn decode(raw: &str) -> Result<HashSet<Id>> {
    let values: Vec<String> = serde_json::from_str(raw)?;
    ensure!(values.len() <= 256, "too many device grants");
    let mut ids = HashSet::new();
    for value in values {
        ensure!(ids.insert(value.parse()?), "duplicate device grant");
    }
    Ok(ids)
}

pub(crate) fn limited(tx: &Transaction<'_>, net: Id, node: Id) -> Result<bool> {
    if !crate::schema::supports_device_limits(tx)? {
        return Ok(false);
    }
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM device_access_limits WHERE network_id=? AND node_id=?)",
        (net.as_bytes(), node.as_bytes()),
        |row| row.get(0),
    )?)
}

impl Editor<'_, '_> {
    pub(super) fn device_access(&self, node: Id, request: DeviceAccess) -> Result<i64> {
        ensure!(
            crate::schema::supports_device_limits(self.tx)?,
            AccessError::Invalid("upgrade the controller database to enable device limits")
        );
        self.live_node(node)?;
        let key = (self.net.as_bytes(), node.as_bytes());
        let owner = self
            .tx
            .query_row(
                "SELECT user_id FROM nodes WHERE network_id=? AND id=?",
                key,
                |r| r.get::<_, Option<[u8; 16]>>(0),
            )?
            .ok_or(AccessError::Invalid("device must belong to a person"))?;
        ensure!(
            !request.inherit || request.grant_ids.is_empty(),
            AccessError::Invalid("inherited access cannot specify individual grants")
        );
        let old = self
            .tx
            .query_row(
                "SELECT grant_ids FROM device_access_limits WHERE network_id=? AND node_id=?",
                key,
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        let next = if request.inherit {
            None
        } else {
            let mut grants = request.grant_ids;
            grants.sort_unstable();
            let encoded = serde_json::to_string(&grants)?;
            let ids = decode(&encoded)
                .map_err(|_| AccessError::Invalid("invalid or duplicate grant IDs"))?;
            let mut eligible = self.tx.prepare(
                "WITH memberships AS (SELECT team_id FROM access_team_members WHERE network_id=?1 AND user_id=?2)
                SELECT EXISTS(
                  SELECT 1 FROM access_grants WHERE network_id=?1 AND id=?3
                    AND (user_id=?2 OR team_id IN memberships)
                  UNION ALL
                  SELECT 1 FROM access_resource_grants WHERE network_id=?1 AND id=?3
                    AND (user_id=?2 OR team_id IN memberships))"
            )?;
            for id in ids {
                let ok: bool = eligible
                    .query_row((self.net.as_bytes(), owner, id.as_bytes()), |r| r.get(0))?;
                ensure!(
                    ok,
                    AccessError::Invalid(
                        "select only grants assigned to the device owner or their teams"
                    )
                );
            }
            Some(encoded)
        };
        if old == next {
            return self.current_epoch();
        }
        if let Some(ids) = &next {
            self.tx.execute(
                "INSERT INTO device_access_limits(network_id,node_id,grant_ids) VALUES(?,?,?)
                 ON CONFLICT(node_id) DO UPDATE SET grant_ids=excluded.grant_ids",
                (key.0, key.1, ids),
            )?;
        } else {
            self.tx.execute(
                "DELETE FROM device_access_limits WHERE network_id=? AND node_id=?",
                key,
            )?;
        }
        let list = |value: Option<String>| {
            value
                .map(|v| serde_json::from_str::<Vec<String>>(&v))
                .transpose()
        };
        self.record("node.access.set", "node", node,
            json!({"user_id":Id::new(owner)?.to_string(),"previous_grant_ids":list(old)?,"grant_ids":list(next)?}))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::access_admin::{Actor, Request, Subject, Target};

    #[test]
    fn edits_are_scoped_epoch_checked_and_audited() -> Result<()> {
        let mut db = rusqlite::Connection::open_in_memory()?;
        let tx = db.transaction()?;
        crate::schema::initialize(&tx, 1)?;
        let net = Id::new([1; 16])?;
        let owner = Id::new([2; 16])?;
        let other = Id::new([3; 16])?;
        let device = Id::new([4; 16])?;
        let team = Id::new([5; 16])?;
        let server = Id::new([6; 16])?;
        let actor = || Actor {
            kind: "administrator",
            id: other,
        };
        let editor = Editor {
            tx: &tx,
            net,
            actor: actor(),
            now: 10,
        };
        tx.execute(
            "INSERT INTO networks(id,name,ipv4_address,ipv4_prefix_length,created_at)
            VALUES(?,'home',x'0a000000',24,1)",
            [net.as_bytes()],
        )?;
        for (id, name) in [(owner, "owner"), (other, "other")] {
            tx.execute(
                "INSERT INTO access_users(id,network_id,name,created_at,updated_at)
                VALUES(?,?,?,1,1)",
                (id.as_bytes(), net.as_bytes(), name),
            )?;
        }
        for (id, name, user) in [
            (device, "laptop", Some(owner.as_bytes())),
            (server, "server", None),
        ] {
            tx.execute(
                "INSERT INTO nodes(id,network_id,user_id,name,created_at)
                VALUES(?,?,?,?,1)",
                (id.as_bytes(), net.as_bytes(), user, name),
            )?;
        }
        tx.execute(
            "INSERT INTO access_teams(id,network_id,name,created_at,updated_at)
            VALUES(?,?,'team',1,1)",
            (team.as_bytes(), net.as_bytes()),
        )?;
        let team_grant = editor.grant(Subject::Team(team), Target::Network)?["grant_id"].clone();
        let direct = editor.grant(Subject::User(owner), Target::Node(server))?["grant_id"].clone();
        let foreign = editor.grant(Subject::User(other), Target::Network)?["grant_id"].clone();
        let save = |node, epoch, inherit, ids: serde_json::Value| -> Result<()> {
            let access = serde_json::from_value(json!({"inherit":inherit,"grant_ids":ids}))?;
            Request::SetDeviceAccess(node, access).execute(&tx, net, actor(), 10, epoch)?;
            Ok(())
        };
        let epoch = Some(editor.current_epoch()?);
        assert!(save(device, None, false, json!([])).is_err());
        assert!(save(server, epoch, false, json!([])).is_err());
        assert!(save(device, epoch, false, json!([team_grant])).is_err());
        assert!(save(device, epoch, false, json!([foreign])).is_err());
        assert!(save(device, epoch, false, json!([direct, direct])).is_err());
        assert!(save(device, epoch, true, json!([direct])).is_err());
        assert!(!limited(&tx, net, device)?);
        editor.member(team, owner, true)?;
        assert!(save(device, epoch, false, json!([direct])).is_err());
        let before = editor.current_epoch()?;
        save(device, Some(before), false, json!([direct, team_grant]))?;
        save(device, Some(before + 1), false, json!([team_grant, direct]))?;
        assert_eq!(editor.current_epoch()?, before + 1);
        assert!(limited(&tx, net, device)?);
        save(device, Some(before + 1), false, json!([]))?;
        assert!(limited(&tx, net, device)?);
        save(device, Some(before + 2), true, json!([]))?;
        assert!(!limited(&tx, net, device)?);
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM audit_events WHERE action='node.access.set' AND target_id=?",
                [device.as_bytes()],
                |r| r.get::<_, i64>(0)
            )?,
            3
        );
        editor.revoke_node(device, "retired")?;
        assert!(save(device, Some(editor.current_epoch()?), false, json!([])).is_err());
        Ok(())
    }
}
