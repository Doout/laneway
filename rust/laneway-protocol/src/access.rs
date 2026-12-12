//! Network-scoped access manifests shared by the controller and CLI.
use serde::{Deserialize, Serialize};

/// Only listed relationships are managed. Omitting an entry leaves it unchanged.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Manifest format, currently 1.
    pub version: u8,
    /// Network which owns every referenced object.
    pub network_id: String,
    /// Explicit membership changes.
    pub memberships: Vec<Membership>,
    /// Explicit grants for named resources.
    pub resource_grants: Vec<Grant>,
}

/// Whether a user should belong to a team.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Membership {
    /// Existing team.
    pub team_id: String,
    /// Existing user.
    pub user_id: String,
    /// False explicitly requests removal.
    pub present: bool,
}

/// Whether a user or team should have a service grant.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    /// Either user or team.
    pub subject_kind: String,
    /// User or team identifier.
    pub subject_id: String,
    /// Named destination.
    pub resource_id: String,
    /// Named service.
    pub service_id: String,
    /// False explicitly requests removal.
    pub present: bool,
}
