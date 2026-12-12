#![cfg(unix)]
use anyhow::{Context, Result};
use laneway_controller::{
    RootCredential, SessionStore,
    access_admin::{Port, Request, ResourceTarget, ServiceProtocol},
    administrators::Caller,
    automation::{Spec, Write, Written},
    backup,
};
use laneway_protocol::Id;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    os::unix::fs::OpenOptionsExt,
};

#[tokio::test]
async fn scoped_plans_are_stable_atomic_and_attributed() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let db = temp.path().join("controller.db");
    let root_file = temp.path().join("root");
    let network = Id::new([1; 16])?;
    let host = Id::new([3; 16])?;
    backup::initialize(&db, network, Id::new([2; 16])?, "test", "100.96.0.0/16")?;
    let sql = Connection::open(&db)?;
    sql.execute(
        "INSERT INTO nodes(id,network_id,name,created_at) VALUES(?,?,'host',1)",
        (host.as_bytes(), network.as_bytes()),
    )?;
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes)?;
    let secret = hex::encode(bytes);
    write!(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&root_file)?,
        "{secret}"
    )?;
    let root = RootCredential::load(&root_file, &db)?;
    let header = format!("Bearer {secret}");
    let mut store = SessionStore::open(&db)?;
    let grant = store.issue_recovery_grant(&header, Some(&root), None)?;
    let candidate = store.recovery_candidate(
        &grant.secret,
        laneway_controller::recovery::Purpose::Bootstrap,
    )?;
    getrandom::fill(&mut bytes)?;
    let hash = laneway_controller::password::PasswordVerifier::new()?
        .hash(zeroize::Zeroizing::new(hex::encode(bytes)))
        .await?;
    store.redeem_recovery(candidate, "test-owner", hash)?;
    let mut create = |req, key: &str| -> Result<Value> {
        Ok(store.bearer_access(&header, Some(&root), Ok(req))?.data[key].clone())
    };
    let team = create(Request::CreateTeam(network, "Staff".into()), "team_id")?;
    let user = create(Request::CreateUser(network, "Alex".into()), "user_id")?;
    let resource = create(
        Request::CreateResource(network, "Wiki".into(), ResourceTarget::Node(host)),
        "resource_id",
    )?;
    let service = create(
        Request::CreateService(
            network,
            "HTTPS".into(),
            ServiceProtocol::Tcp,
            vec![Port {
                first: 443,
                last: 443,
            }],
        ),
        "service_id",
    )?;
    let mut issue = |name: &str, permissions: Vec<String>| -> Result<(String, String)> {
        let caller = || Caller::Bearer {
            header: &header,
            root: Some(&root),
        };
        let Written::Principal(account) = store
            .write_automation(
                caller(),
                Write::Create(Spec {
                    name: name.to_string(),
                    all_networks: false,
                    network_ids: vec![network],
                    permissions,
                }),
            )?
            .result
        else {
            anyhow::bail!("missing account")
        };
        let Written::Issued { bearer, .. } = store
            .write_automation(
                caller(),
                Write::Issue {
                    principal: account.principal_id.parse()?,
                    label: "test".into(),
                    expires: sql.query_row("SELECT unixepoch()+600", [], |r| r.get(0))?,
                },
            )?
            .result
        else {
            anyhow::bail!("missing token")
        };
        Ok((format!("Bearer {}", bearer.as_str()), account.principal_id))
    };
    let (read, _) = issue("viewer", vec!["acl.read".into()])?;
    let (write, actor) = issue("writer", vec!["acl.read".into(), "acl.manage".into()])?;
    let desired = json!({"version":1,"network_id":network.to_string(),
      "memberships":[{"user_id":user,"team_id":team,"present":true}],
      "resource_grants":[{"subject_kind":"team","subject_id":team,"resource_id":resource,"service_id":service,"present":true}]});
    let mut run = |auth: &str, body: &Value, apply: bool, epoch: Option<i64>| -> Result<Value> {
        let data = serde_json::from_value(body.clone())?;
        let req = if apply {
            Request::ApplyAccess(network, data)
        } else {
            Request::PlanAccess(network, data)
        };
        Ok(store.bearer_access_if(auth, None, epoch, Ok(req))?.data)
    };
    let plan = run(&read, &desired, false, None)?;
    assert_eq!(plan["changed"], true);
    let epoch = plan["configuration_epoch"].as_i64().context("epoch")?;
    assert!(run(&read, &desired, true, Some(epoch)).is_err());
    assert!(run(&write, &desired, true, None).is_err());
    let mut invalid = desired.clone();
    invalid["resource_grants"][0]["service_id"] = json!(Id::new([7; 16])?.to_string());
    assert!(run(&write, &invalid, true, Some(epoch)).is_err());
    assert_eq!(run(&read, &desired, false, None)?, plan);
    let applied = run(&write, &desired, true, Some(epoch))?;
    assert_eq!(applied["configuration_epoch"], epoch + 2);
    assert!(run(&write, &desired, true, Some(epoch)).is_err());
    let replay = run(&write, &desired, true, Some(epoch + 2))?;
    assert_eq!(replay["changed"], false);
    assert_eq!(replay["configuration_epoch"], epoch + 2);
    assert_eq!(sql.query_row("SELECT count(*) FROM audit_events WHERE actor_kind='service_principal' AND lower(hex(actor_id))=?",[actor],|r|r.get::<_,i64>(0))?,2);
    let mut removal = desired;
    removal["memberships"] = json!([]);
    removal["resource_grants"][0]["present"] = json!(false);
    run(&write, &removal, true, Some(epoch + 2))?;
    assert_eq!(
        sql.query_row("SELECT count(*) FROM access_team_members", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    assert_eq!(
        sql.query_row("SELECT count(*) FROM access_resource_grants", [], |r| r
            .get::<_, i64>(0))?,
        0
    );
    fs::remove_file(root_file)?;
    Ok(())
}
