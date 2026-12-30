use super::{
    AUTH, Failure, INTERNAL, Reply, State, credential,
    form::{json_form, required_json_form},
    malformed,
    mutations::{DENIED, csrf_proof},
    no_content, response, with_session_headers,
};
use hyper::{Method, Request, StatusCode as S, body::Incoming, header};
use laneway_controller::{
    SessionError, SessionStore,
    access_admin::{
        AccessError, AclRule, AclSelector, BrowserAccess, Diagnostics, NodeRecoveryApproval, Port,
        Preview, Request as Action, ResourceTarget, RouteMode, RouteSpec, ServiceProtocol, Subject,
        Target,
    },
    node_location::Location,
};
use laneway_protocol::Id;
use serde::Deserialize;

pub(super) enum Route<'a> {
    Inventory(&'a str),
    PlanAccess(&'a str),
    ApplyAccess(&'a str),
    PrivateDns(&'a str),
    EndpointStatuses(&'a str),
    Topology(&'a str),
    FleetUpdates(&'a str),
    OperationalAlerts(&'a str),
    AcknowledgeAlert(&'a str, &'a str),
    AdvanceFleetUpdate(&'a str, &'a str, bool),
    NodeLocations(&'a str),
    NodeLocation(&'a str),
    ListRoutes(&'a str),
    AssignSubnet,
    ApproveAdvertisement(&'a str),
    RejectAdvertisement(&'a str),
    Invitations(&'a str),
    CancelInvitation(&'a str),
    WithdrawAdvertisement(&'a str),
    Certificates(&'a str),
    RevokeCertificate(&'a str, &'a str),
    RevokeNode(&'a str),
    IssueNodeRecovery(&'a str),
    DeviceAccess(&'a str),
    NodeCapabilities(&'a str),
    RelayCollection(&'a str),
    RelayUpdate(&'a str),
    RelayDisable(&'a str),
    AclRules(&'a str),
    AclRule(&'a str),
    PolicyPreview(&'a str),
    Diagnostics(&'a str),
    PolicyHistory(&'a str),
    RestorePolicy(&'a str, &'a str),
    UserCreate(&'a str),
    UserUpdate(&'a str),
    OffboardUser(&'a str),
    TeamCreate(&'a str),
    Membership(&'a str, &'a str),
    GrantCreate(&'a str),
    GrantDelete(&'a str),
    ResourceCreate(&'a str),
    ResourceUpdate(&'a str),
    ServiceCreate(&'a str),
    ServiceUpdate(&'a str),
    ResourceGrantCreate(&'a str),
    ResourceGrantDelete(&'a str),
}
impl<'a> Route<'a> {
    pub(super) fn parse(parts: &[&'a str]) -> Option<Self> {
        use Route::*;
        Some(match parts {
            ["", "v1", "admin", "networks", id, "access-subjects"] => Inventory(id),
            ["", "v1", "admin", "networks", id, "access-plan"] => PlanAccess(id),
            ["", "v1", "admin", "networks", id, "access-apply"] => ApplyAccess(id),
            ["", "v1", "admin", "networks", id, "private-dns"] => PrivateDns(id),
            ["", "v1", "admin", "networks", id, "endpoint-statuses"] => EndpointStatuses(id),
            ["", "v1", "admin", "networks", id, "topology"] => Topology(id),
            ["", "v1", "admin", "networks", id, "fleet-updates"] => FleetUpdates(id),
            ["", "v1", "admin", "networks", id, "alerts"] => OperationalAlerts(id),
            [
                "",
                "v1",
                "admin",
                "networks",
                net,
                "alerts",
                id,
                "acknowledge",
            ] => AcknowledgeAlert(net, id),
            [
                "",
                "v1",
                "admin",
                "networks",
                net,
                "fleet-updates",
                id,
                "promote",
            ] => AdvanceFleetUpdate(net, id, false),
            [
                "",
                "v1",
                "admin",
                "networks",
                net,
                "fleet-updates",
                id,
                "cancel",
            ] => AdvanceFleetUpdate(net, id, true),
            ["", "v1", "admin", "networks", id, "node-locations"] => NodeLocations(id),
            ["", "v1", "admin", "nodes", id, "location"] => NodeLocation(id),
            ["", "v1", "admin", "networks", id, "routes"] => ListRoutes(id),
            ["", "v1", "admin", "routes", "assign"] => AssignSubnet,
            ["", "v1", "admin", "networks", id, "enrollment-tokens"] => Invitations(id),
            ["", "v1", "admin", "enrollment-tokens", id, "revoke"] => CancelInvitation(id),
            ["", "v1", "admin", "routes", id, "reject"] => RejectAdvertisement(id),
            ["", "v1", "admin", "routes", id, "approve"] => ApproveAdvertisement(id),
            ["", "v1", "admin", "routes", id, "withdraw"] => WithdrawAdvertisement(id),
            ["", "v1", "admin", "networks", id, "certificates"] => Certificates(id),
            [
                "",
                "v1",
                "admin",
                "networks",
                id,
                "certificates",
                serial,
                "revoke",
            ] => RevokeCertificate(id, serial),
            ["", "v1", "admin", "nodes", id, "revoke"] => RevokeNode(id),
            ["", "v1", "admin", "nodes", id, "credential-recovery-grants"] => IssueNodeRecovery(id),
            ["", "v1", "admin", "nodes", id, "access"] => DeviceAccess(id),
            ["", "v1", "admin", "nodes", id, "capabilities"] => NodeCapabilities(id),
            ["", "v1", "admin", "networks", id, "relays"] => RelayCollection(id),
            ["", "v1", "admin", "relays", id] => RelayUpdate(id),
            ["", "v1", "admin", "relays", id, "disable"] => RelayDisable(id),
            ["", "v1", "admin", "networks", id, "acl-rules"] => AclRules(id),
            ["", "v1", "admin", "acl-rules", id] => AclRule(id),
            ["", "v1", "admin", "networks", id, "policy-preview"] => PolicyPreview(id),
            ["", "v1", "admin", "networks", id, "diagnostics"] => Diagnostics(id),
            ["", "v1", "admin", "networks", id, "policy-history"] => PolicyHistory(id),
            [
                "",
                "v1",
                "admin",
                "networks",
                id,
                "policy-history",
                revision,
                "restore",
            ] => RestorePolicy(id, revision),
            ["", "v1", "admin", "networks", id, "users"] => UserCreate(id),
            ["", "v1", "admin", "users", id, "offboard"] => OffboardUser(id),
            ["", "v1", "admin", "users", id] => UserUpdate(id),
            ["", "v1", "admin", "networks", id, "teams"] => TeamCreate(id),
            ["", "v1", "admin", "teams", id, "members", user] => Membership(id, user),
            ["", "v1", "admin", "networks", id, "access-grants"] => GrantCreate(id),
            ["", "v1", "admin", "access-grants", id] => GrantDelete(id),
            ["", "v1", "admin", "networks", id, "resources"] => ResourceCreate(id),
            ["", "v1", "admin", "resources", id] => ResourceUpdate(id),
            ["", "v1", "admin", "networks", id, "services"] => ServiceCreate(id),
            ["", "v1", "admin", "services", id] => ServiceUpdate(id),
            ["", "v1", "admin", "networks", id, "resource-access-grants"] => {
                ResourceGrantCreate(id)
            }
            ["", "v1", "admin", "resource-access-grants", id] => ResourceGrantDelete(id),
            _ => return None,
        })
    }
    fn allow(&self) -> &'static str {
        match self {
            Self::Inventory(_)
            | Self::PrivateDns(_)
            | Self::PolicyHistory(_)
            | Self::Invitations(_)
            | Self::ListRoutes(_)
            | Self::Certificates(_)
            | Self::EndpointStatuses(_)
            | Self::Topology(_)
            | Self::OperationalAlerts(_)
            | Self::NodeLocations(_) => "GET, HEAD",
            Self::NodeLocation(_) => "DELETE, PUT",
            Self::DeviceAccess(_) | Self::NodeCapabilities(_) | Self::RelayUpdate(_) => "PUT",
            Self::RelayCollection(_) => "GET, HEAD, POST",
            Self::AclRules(_) | Self::FleetUpdates(_) => "GET, HEAD, POST",
            Self::AclRule(_) => "DELETE, PUT",
            Self::UserCreate(_)
            | Self::AssignSubnet
            | Self::RejectAdvertisement(_)
            | Self::CancelInvitation(_)
            | Self::ApproveAdvertisement(_)
            | Self::WithdrawAdvertisement(_)
            | Self::RevokeCertificate(..)
            | Self::RevokeNode(_)
            | Self::IssueNodeRecovery(_)
            | Self::RelayDisable(_)
            | Self::PlanAccess(_)
            | Self::ApplyAccess(_)
            | Self::PolicyPreview(_)
            | Self::Diagnostics(_)
            | Self::AdvanceFleetUpdate(..)
            | Self::AcknowledgeAlert(..)
            | Self::RestorePolicy(..)
            | Self::OffboardUser(_)
            | Self::TeamCreate(_)
            | Self::GrantCreate(_)
            | Self::ResourceCreate(_)
            | Self::ServiceCreate(_)
            | Self::ResourceGrantCreate(_) => "POST",
            Self::UserUpdate(_) | Self::ResourceUpdate(_) | Self::ServiceUpdate(_) => "PATCH",
            Self::Membership(..) => "DELETE, PUT",
            Self::GrantDelete(_) | Self::ResourceGrantDelete(_) => "DELETE",
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct NameForm {
    name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignForm {
    network_id: String,
    node_id: String,
    prefix: ipnet::IpNet,
    mode: RouteMode,
    #[serde(default)]
    metric: u32,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CapabilitiesForm {
    enabled_capabilities: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationForm {
    reason: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeRecoveryForm {
    certificate_serial: String,
    reason: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocationForm {
    label: String,
    latitude: Option<f64>,
    longitude: Option<f64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayRegisterForm {
    service_id: String,
    node_id: Option<String>,
    name: String,
    endpoint: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayUpdateForm {
    name: String,
    endpoint: String,
    #[serde(default)]
    enabled: bool,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EnabledForm {
    enabled: Option<bool>,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AclCreateForm {
    priority: u32,
    action: String,
    selector: Option<AclSelector>,
    description: String,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AclUpdateForm {
    priority: u32,
    action: String,
    selector: Option<AclSelector>,
    description: String,
    enabled: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpochForm {
    expected_configuration_epoch: i64,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct GrantForm {
    subject_kind: String,
    subject_id: String,
    target_kind: String,
    node_id: String,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ResourceForm {
    name: String,
    target_kind: String,
    node_id: Option<String>,
    route_id: Option<String>,
    prefix: Option<String>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceForm {
    name: String,
    protocol: Option<ServiceProtocol>,
    // An omitted ports field is allowed for non-port protocols; explicit
    // null (and an explicit empty array for any/ICMP) is not.
    #[serde(default, deserialize_with = "non_null_ports")]
    ports: Option<Vec<Port>>,
}
fn non_null_ports<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Port>>, D::Error> {
    Vec::<Port>::deserialize(deserializer).map(Some)
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ResourceGrantForm {
    subject_kind: String,
    subject_id: String,
    resource_id: String,
    service_id: String,
}

pub(super) async fn handle(
    req: Request<Incoming>,
    state: State,
    id: &str,
    route: Route<'_>,
) -> Result<Reply, Failure> {
    let head = req.method() == Method::HEAD;
    if !route
        .allow()
        .split(", ")
        .any(|method| req.method().as_str() == method)
    {
        let mut r = Failure(
            S::METHOD_NOT_ALLOWED,
            "ERROR_CODE_MALFORMED",
            "method not allowed",
            false,
        )
        .reply(id, head);
        r.headers_mut().insert(
            header::ALLOW,
            header::HeaderValue::from_static(route.allow()),
        );
        return Ok(r);
    }
    let auth = credential(req.headers())?;
    let empty = matches!(
        route,
        Route::NodeLocation(_) | Route::AdvanceFleetUpdate(..) | Route::AcknowledgeAlert(..)
    );
    let access = if matches!(
        route,
        Route::PlanAccess(_) | Route::PolicyPreview(_) | Route::Diagnostics(_)
    ) {
        BrowserAccess::Query
    } else if matches!(*req.method(), Method::GET | Method::HEAD) {
        BrowserAccess::Read
    } else {
        BrowserAccess::Write
    };
    let creates = req.method() == Method::POST
        && matches!(
            route,
            Route::AclRules(_)
                | Route::FleetUpdates(_)
                | Route::IssueNodeRecovery(_)
                | Route::RelayCollection(_)
                | Route::UserCreate(_)
                | Route::TeamCreate(_)
                | Route::GrantCreate(_)
                | Route::ResourceCreate(_)
                | Route::ServiceCreate(_)
                | Route::ResourceGrantCreate(_)
        );
    let put = req.method() == Method::PUT;
    let proof = (access != BrowserAccess::Read)
        .then(|| csrf_proof(req.headers()).filter(|_| crate::origin::same_origin(req.headers())))
        .flatten();
    let expected_epoch = if access == BrowserAccess::Write {
        let mut epoch = None;
        for (key, value) in form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes())
        {
            if key != "expected_configuration_epoch" || epoch.is_some() {
                return Err(malformed("expected one configuration epoch"));
            }
            epoch = Some(
                value
                    .parse::<i64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or(malformed("invalid configuration epoch"))?,
            );
        }
        epoch
    } else {
        None
    };
    let provider = state.locations.as_ref().map(|db| db.provider());
    let action = decode(route, req, put, provider)
        .await
        .map_err(anyhow::Error::from);
    let permit = state
        .queries
        .try_acquire_owned()
        .map_err(|_| crate::http::QUERY_BUSY)?;
    let (data, meta) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let _permit = permit;
        let mut store = SessionStore::open(&state.database)?;
        Ok(match auth {
            super::Credential::Session(token) => {
                let reply = store.browser_access(
                    &token,
                    proof.as_deref(),
                    access,
                    expected_epoch,
                    action,
                )?;
                (reply.list, Some((reply.id, reply.idle, reply.absolute)))
            }
            super::Credential::Bearer(header) => (
                store.bearer_access_if(&header, state.root.as_deref(), expected_epoch, action)?,
                None,
            ),
        })
    })
    .await
    .map_err(|_| INTERNAL)?
    .map_err(failure)?;
    if empty {
        return with_session_headers(no_content(id), meta);
    }
    let status = if data.created.unwrap_or(creates) {
        S::CREATED
    } else {
        S::OK
    };
    let data = serde_json::to_vec(&data.data).map_err(|_| INTERNAL)?;
    with_session_headers(response(status, id, data, head), meta)
}

async fn decode(
    route: Route<'_>,
    req: Request<Incoming>,
    put: bool,
    location_provider: Option<&'static str>,
) -> Result<Action, Failure> {
    Ok(match route {
        Route::DeviceAccess(node) => {
            Action::SetDeviceAccess(parse(node)?, required_json_form(req).await?)
        }
        Route::Inventory(net) => Action::Inventory(parse(net)?),
        Route::PlanAccess(net) => Action::PlanAccess(parse(net)?, required_json_form(req).await?),
        Route::ApplyAccess(net) => Action::ApplyAccess(parse(net)?, required_json_form(req).await?),
        Route::PrivateDns(net) => Action::PrivateDns(parse(net)?),
        Route::OperationalAlerts(net) => Action::OperationalAlerts(parse(net)?),
        Route::AcknowledgeAlert(net, id) => Action::AcknowledgeAlert(parse(net)?, parse(id)?),
        Route::FleetUpdates(net) => {
            let net = parse(net)?;
            if req.method() == Method::POST {
                Action::CreateFleetUpdate(net, required_json_form(req).await.map_err(Into::into))
            } else {
                Action::FleetUpdates(
                    net,
                    super::list_limit(req.uri().query(), 100)
                        .map_err(|_| malformed("invalid limit"))?,
                )
            }
        }
        Route::AdvanceFleetUpdate(net, id, cancel) => {
            Action::AdvanceFleetUpdate(parse(net)?, parse(id)?, cancel)
        }
        Route::IssueNodeRecovery(id) => Action::IssueNodeRecovery(
            parse(id)?,
            required_json_form::<NodeRecoveryForm>(req)
                .await
                .and_then(|form| {
                    let certificate_serial = hex::decode(&form.certificate_serial)
                        .map_err(|_| malformed("invalid certificate serial"))?;
                    Ok(NodeRecoveryApproval {
                        certificate_serial,
                        reason: form.reason,
                    })
                })
                .map_err(Into::into),
        ),
        // Keep the target even when decoding fails so the route's read
        // permission and network scope take precedence over body errors.
        Route::PolicyPreview(net) => Action::PolicyPreview(
            parse(net)?,
            required_json_form::<Preview>(req).await.map_err(Into::into),
        ),
        Route::Diagnostics(net) => Action::Diagnostics(
            parse(net)?,
            required_json_form::<Diagnostics>(req)
                .await
                .map_err(Into::into),
        ),
        Route::PolicyHistory(net) => Action::PolicyHistory(
            parse(net)?,
            super::list_limit(req.uri().query(), 50).map_err(|_| malformed("invalid limit"))?,
        ),
        Route::RestorePolicy(net, revision) => {
            let revision = revision
                .parse::<i64>()
                .ok()
                .filter(|count| *count > 0)
                .ok_or_else(|| malformed("invalid revision"))?;
            let form = required_json_form::<EpochForm>(req).await?;
            Action::RestorePolicy(parse(net)?, revision, form.expected_configuration_epoch)
        }
        Route::EndpointStatuses(net) => Action::EndpointStatuses(
            parse(net)?,
            super::query_limit(req.uri().query())
                .map_err(|_| malformed("limit must be an integer from 1 through 1000"))?,
        ),
        Route::Topology(net) => Action::Topology(
            parse(net)?,
            super::list_limit(req.uri().query(), 1000)
                .map_err(|_| malformed("limit must be an integer from 1 through 1000"))?,
        ),
        Route::NodeLocations(net) => Action::NodeLocations(
            parse(net)?,
            super::query_limit(req.uri().query())
                .map_err(|_| malformed("limit must be an integer from 1 through 1000"))?,
            location_provider,
        ),
        Route::NodeLocation(id) if put => {
            let id = parse(id)?;
            let form = required_json_form::<LocationForm>(req).await?;
            let (Some(latitude), Some(longitude)) = (form.latitude, form.longitude) else {
                return Err(malformed("latitude and longitude are required"));
            };
            Action::SetNodeLocation(
                id,
                Some(Location {
                    label: form.label,
                    latitude,
                    longitude,
                    accuracy_km: 0,
                }),
            )
        }
        Route::NodeLocation(id) => Action::SetNodeLocation(parse(id)?, None),
        Route::ListRoutes(net) => Action::ListRoutes(
            parse(net)?,
            super::query_limit(req.uri().query()).map_err(|_| malformed("invalid limit"))?,
        ),
        Route::AssignSubnet => {
            let f = required_json_form::<AssignForm>(req).await?;
            Action::AssignRoute(
                parse(&f.network_id)?,
                parse(&f.node_id)?,
                RouteSpec {
                    prefix: f.prefix,
                    mode: f.mode,
                    metric: f.metric,
                },
            )
        }
        Route::Invitations(net) => {
            let query = req.uri().query().unwrap_or_default();
            let mut after = None;
            let mut has_limit = false;
            for (key, value) in form_urlencoded::parse(query.as_bytes()) {
                match key.as_ref() {
                    "after" if after.is_none() => after = Some(parse(&value)?),
                    "limit" if !has_limit => has_limit = true,
                    _ => return Err(malformed("expected a single limit and after token ID")),
                }
            }
            Action::ListInvitations(
                parse(net)?,
                super::query_limit(Some(query)).map_err(|_| malformed("invalid limit"))?,
                after,
            )
        }
        Route::CancelInvitation(id) => Action::CancelInvitation(parse(id)?),
        Route::RejectAdvertisement(id) => Action::RejectRoute(parse(id)?),
        Route::ApproveAdvertisement(id) => Action::ApproveRoute(parse(id)?),
        Route::WithdrawAdvertisement(id) => Action::WithdrawRoute(parse(id)?),
        Route::Certificates(net) => Action::ListCertificates(
            parse(net)?,
            super::query_limit(req.uri().query()).map_err(|_| malformed("invalid limit"))?,
        ),
        Route::RevokeCertificate(net, serial) => Action::RevokeCertificate(
            parse(net)?,
            super::revocation::parse_serial(serial)
                .filter(|raw| raw[0] != 0)
                .ok_or(malformed("invalid certificate serial"))?,
            required_json_form::<RevocationForm>(req).await?.reason,
        ),
        Route::RevokeNode(id) => Action::RevokeNode(
            parse(id)?,
            required_json_form::<RevocationForm>(req).await?.reason,
        ),
        Route::NodeCapabilities(id) => Action::SetNodeCapabilities(
            parse(id)?,
            json_form::<CapabilitiesForm>(req)
                .await?
                .enabled_capabilities,
        ),
        Route::RelayCollection(net) if req.method() == Method::POST => {
            let net = parse(net)?;
            let form = required_json_form::<RelayRegisterForm>(req).await?;
            Action::RegisterRelay {
                net,
                service: parse(&form.service_id)?,
                node: form
                    .node_id
                    .as_deref()
                    .filter(|id| !id.is_empty())
                    .map(parse)
                    .transpose()?,
                name: form.name,
                endpoint: form.endpoint,
            }
        }
        Route::RelayCollection(net) => Action::ListRelays(
            parse(net)?,
            super::query_limit(req.uri().query()).map_err(|_| malformed("invalid limit"))?,
        ),
        Route::RelayUpdate(id) => {
            let id = parse(id)?;
            let form = required_json_form::<RelayUpdateForm>(req).await?;
            Action::UpdateRelay(id, form.name, form.endpoint, form.enabled)
        }
        Route::RelayDisable(id) => Action::DisableRelay(parse(id)?),
        Route::AclRules(net) if req.method() == Method::POST => {
            let id = parse(net)?;
            let f = json_form::<AclCreateForm>(req).await?;
            Action::CreateAclRule(
                id,
                AclRule {
                    priority: f.priority,
                    action: f.action,
                    selector: f.selector.ok_or(malformed("selector is required"))?,
                    description: f.description,
                    enabled: true,
                },
            )
        }
        Route::AclRules(net) => Action::ListAclRules(
            parse(net)?,
            super::query_limit(req.uri().query()).map_err(|_| malformed("invalid limit"))?,
        ),
        Route::AclRule(id) if put => {
            let id = parse(id)?;
            let f = json_form::<AclUpdateForm>(req).await?;
            Action::UpdateAclRule(
                id,
                AclRule {
                    priority: f.priority,
                    action: f.action,
                    selector: f.selector.ok_or(malformed("selector is required"))?,
                    description: f.description,
                    enabled: f.enabled,
                },
            )
        }
        Route::AclRule(id) => Action::DeleteAclRule(parse(id)?),
        Route::UserCreate(net) => {
            Action::CreateUser(parse(net)?, json_form::<NameForm>(req).await?.name)
        }
        Route::TeamCreate(net) => {
            Action::CreateTeam(parse(net)?, json_form::<NameForm>(req).await?.name)
        }
        Route::OffboardUser(id) => {
            let form = required_json_form::<EpochForm>(req).await?;
            Action::OffboardUser(parse(id)?, form.expected_configuration_epoch)
        }
        Route::UserUpdate(id) => Action::SetUserEnabled(parse(id)?, enabled(req).await?),
        Route::Membership(team, user) => Action::SetMember(parse(team)?, parse(user)?, put),
        Route::GrantDelete(id) => Action::DeleteGrant(parse(id)?),
        Route::GrantCreate(net) => {
            let net = parse(net)?;
            let form = json_form::<GrantForm>(req).await?;
            let subject = subject(&form.subject_kind, &form.subject_id)?;
            let target = match form.target_kind.as_str() {
                "network" if form.node_id.is_empty() => Target::Network,
                "node" => Target::Node(parse(&form.node_id)?),
                "exit" => Target::Exit(parse(&form.node_id)?),
                _ => return Err(malformed("invalid grant target")),
            };
            Action::CreateGrant {
                net,
                subject,
                target,
            }
        }
        Route::ResourceCreate(net) => {
            let net = parse(net)?;
            let form = json_form::<ResourceForm>(req).await?;
            let target = match (
                form.target_kind.as_str(),
                form.node_id.as_deref().filter(|s| !s.is_empty()),
                form.route_id.as_deref().filter(|s| !s.is_empty()),
                form.prefix.as_deref().filter(|s| !s.is_empty()),
            ) {
                ("node", Some(node), None, None) => ResourceTarget::Node(parse(node)?),
                ("prefix", None, Some(route), Some(prefix)) => ResourceTarget::Prefix {
                    route: parse(route)?,
                    prefix: prefix.parse().map_err(|_| malformed("invalid prefix"))?,
                },
                _ => return Err(malformed("invalid resource target")),
            };
            Action::CreateResource(net, form.name, target)
        }
        Route::ResourceUpdate(id) => Action::SetResourceEnabled(parse(id)?, enabled(req).await?),
        Route::ServiceCreate(net) => {
            let net = parse(net)?;
            let form = json_form::<ServiceForm>(req).await?;
            let protocol = form
                .protocol
                .ok_or(malformed("service protocol is required"))?;
            if protocol.supports_ports() != form.ports.is_some() {
                return Err(malformed("only TCP and UDP require port ranges"));
            }
            Action::CreateService(net, form.name, protocol, form.ports.unwrap_or_default())
        }
        Route::ServiceUpdate(id) => Action::SetServiceEnabled(parse(id)?, enabled(req).await?),
        Route::ResourceGrantCreate(net) => {
            let net = parse(net)?;
            let form = json_form::<ResourceGrantForm>(req).await?;
            Action::CreateResourceGrant {
                net,
                subject: subject(&form.subject_kind, &form.subject_id)?,
                resource: parse(&form.resource_id)?,
                service: parse(&form.service_id)?,
            }
        }
        Route::ResourceGrantDelete(id) => Action::DeleteResourceGrant(parse(id)?),
    })
}
pub(super) fn parse(value: &str) -> Result<Id, Failure> {
    value.parse().map_err(|_| malformed("invalid identifier"))
}
fn subject(kind: &str, id: &str) -> Result<Subject, Failure> {
    let id = parse(id)?;
    match kind {
        "user" => Ok(Subject::User(id)),
        "team" => Ok(Subject::Team(id)),
        _ => Err(malformed("invalid grant subject")),
    }
}
async fn enabled(req: Request<Incoming>) -> Result<bool, Failure> {
    json_form::<EnabledForm>(req)
        .await?
        .enabled
        .ok_or(malformed("enabled is required"))
}
pub(super) fn failure(e: anyhow::Error) -> Failure {
    match e.downcast_ref::<AccessError>() {
        Some(AccessError::Invalid(detail)) => return malformed(detail),
        Some(AccessError::Missing) => {
            return Failure(
                S::NOT_FOUND,
                "ERROR_CODE_MALFORMED",
                "record not found",
                false,
            );
        }
        Some(AccessError::Stale) => {
            return Failure(
                S::CONFLICT,
                "ERROR_CODE_PERMISSION_DENIED",
                "The network configuration changed. Refresh and review the changes before retrying.",
                false,
            );
        }
        Some(AccessError::Conflict) => {
            return Failure(
                S::CONFLICT,
                "ERROR_CODE_PERMISSION_DENIED",
                "request conflicts with controller state",
                false,
            );
        }
        None => {}
    }
    match e.downcast_ref::<SessionError>() {
        Some(SessionError::Denied) => DENIED,
        Some(_) => AUTH,
        None => e.downcast::<Failure>().unwrap_or(INTERNAL),
    }
}
