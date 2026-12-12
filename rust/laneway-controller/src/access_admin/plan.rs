//! Evaluate a bounded access manifest in one authorized SQLite snapshot.
use super::{AccessError, Subject, subjects::Editor};
use anyhow::{Result, ensure};
use laneway_protocol::{Id, access::Manifest};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::HashSet;

fn parse(raw: &str) -> Result<Id> {
    raw.parse()
        .map_err(|_| AccessError::Invalid("invalid access manifest identifier").into())
}

impl Editor<'_, '_> {
    pub(super) fn access_plan(&self, desired: Manifest, apply: bool) -> Result<Value> {
        ensure!(
            desired.version == 1 && parse(&desired.network_id)? == self.net,
            AccessError::Invalid("expected a v1 manifest for this network")
        );
        ensure!(
            desired.memberships.len() <= 128 && desired.resource_grants.len() <= 128,
            AccessError::Invalid("at most 128 memberships and 128 grants per request")
        );
        let epoch = self.current_epoch()?;
        let mut memberships = Vec::new();
        let mut grants = Vec::new();
        let mut seen_members = HashSet::new();
        let mut seen_grants = HashSet::new();
        for item in desired.memberships {
            let team = parse(&item.team_id)?;
            let user = parse(&item.user_id)?;
            ensure!(
                seen_members.insert((team, user)),
                AccessError::Invalid("duplicate membership")
            );
            self.resolve_subject(Subject::Team(team))?;
            self.resolve_subject(Subject::User(user))?;
            let present: bool = self.tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM access_team_members
                 WHERE network_id=? AND team_id=? AND user_id=?)",
                params![self.net.as_bytes(), team.as_bytes(), user.as_bytes()],
                |r| r.get(0),
            )?;
            if present != item.present {
                if apply {
                    self.member(team, user, item.present)?;
                }
                memberships.push(item);
            }
        }
        for item in desired.resource_grants {
            let id = parse(&item.subject_id)?;
            let subject = match item.subject_kind.as_str() {
                "user" => Subject::User(id),
                "team" => Subject::Team(id),
                _ => return Err(AccessError::Invalid("unknown grant subject").into()),
            };
            let resolved = self.resolve_subject(subject)?;
            let resource = parse(&item.resource_id)?;
            let service = parse(&item.service_id)?;
            ensure!(
                seen_grants.insert((resolved.kind, id, resource, service)),
                AccessError::Invalid("duplicate resource grant")
            );
            let found: Option<[u8; 16]> = self
                .tx
                .query_row(
                    "SELECT id FROM access_resource_grants WHERE network_id=? AND subject_kind=?
                 AND user_id IS ? AND team_id IS ? AND resource_id=? AND service_id=?",
                    params![
                        self.net.as_bytes(),
                        resolved.kind,
                        resolved.user.as_ref().map(Id::as_bytes),
                        resolved.team.as_ref().map(Id::as_bytes),
                        resource.as_bytes(),
                        service.as_bytes()
                    ],
                    |r| r.get(0),
                )
                .optional()?;
            if item.present == found.is_some() {
                continue;
            }
            if let Some(grant) = found {
                if apply {
                    self.delete_resource_grant(Id::new(grant)?)?;
                }
            } else if apply {
                self.resource_grant(subject, resource, service)?;
            } else {
                self.require_grant_targets(resource, service)?;
            }
            grants.push(item);
        }
        Ok(
            json!({"version":1,"network_id":self.net.to_string(),"applied":apply,
            "previous_configuration_epoch":epoch, "configuration_epoch":self.current_epoch()?,
            "changed": !memberships.is_empty() || !grants.is_empty(),
            "memberships":memberships, "resource_grants":grants}),
        )
    }
}
