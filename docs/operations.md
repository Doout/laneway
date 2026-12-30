# Operations

Use the [root README](../README.md) for first-time setup and the
[Compose guide](https://github.com/Doout/laneway/blob/main/deploy/compose/README.md) for deployment and recovery.
See [Shared tenant control plane](https://github.com/Doout/laneway/blob/main/docs/shared-tenant-control-plane.md) for the
separate, opt-in tenant deployment.

## Boundaries

| Component | Listener | Host access |
| --- | --- | --- |
| Relay | UDP `4433`; TCP `443` public HTTPS and fallback | Public; no network-admin capability |
| Controller | TCP+UDP `8443` private mTLS | No network-admin capability |
| Docker Connector | None | Outbound only; no capabilities or TUN |
| Host Node | `/run/laneway/lanewayd.sock` | `/dev/net/tun` and `NET_ADMIN` |
| Diagnostics | Disabled | Loopback only |

Keep service keys private and keep the offline root CA key and recovery identity
off the control-plane host. Laneway does not manage the host firewall.

## Limit access for one device

1. In **Devices**, choose **Add device**. Select **Pair a Mac** or
   **Other personal device**, then choose the person who will use it.
2. Under **Access after sign-in**, keep **Start with no grants** to review
   access after the device joins. This is the default for administrators who
   can manage access and view devices on a controller with device limits.
   **Follow owner access** gives the device all current and future grants
   assigned to the person or their teams.
3. Follow the [Mac pairing steps](mac.md#invite-someone) or send the one-time
   token privately. For a terminal connection, run the displayed command on
   the device and paste the token at the prompt.
4. After enrollment, choose **Review device access** on the invitation.
   To return later, open **People → Invitations** or find the device under
   **Devices**. Choose **Edit access** and **Only selected grants**.
5. Select the services, devices, network or exits this device needs. Save,
   then choose **Check access**. The device picks up the change when it
   refreshes its policy. Cached policy can remain valid until its lease expires.

For example, to allow only file sharing, select the specific file service
and leave broader device and network grants unchecked. If the owner lacks
that grant, use **Add a grant** on the device page. Creating an owner grant
also gives it to every device that follows that owner. After saving the grant,
select it separately on this device.

A selection limits what this device can reach. Other devices keep their own
settings. Selecting no grants leaves the device enrolled with no managed
access. Limited devices also lose access to the separate Twingate gateway.
Removing a team membership makes its grants inactive. Restoring membership
can reactivate a previously selected grant. To retire a device, open
**Device management and IDs** and choose **Revoke device**.

### Enable device limits on an existing controller

New Rust controller databases include schema 20. Startup leaves existing
databases unchanged. For schema 18 or 19, stop the controller, then use the
updated controller binary and a fresh backup path. Substitute the actual
paths for both arguments.

```sh
laneway-controller backup DATABASE NEW_BACKUP_DATABASE
laneway-controller migrate-device-access DATABASE
```

Restart with the matching controller and console. Existing devices and
invitations retain their previous access. Check **Devices → Add device**
for the access choice after selecting an owner. Older controllers require
restoring the pre-upgrade backup to a separate database. That copy excludes
changes made after the backup.

## Check a connection

Open the device in **Devices** and choose **Device reports** for recent
authenticated reports. An expired report leaves path and route health
unknown. Acknowledging an alert records that someone saw it.

In **Access**, choose **Check access**. Select the device and
enter the destination IP, protocol and port. Review the matching rule and
the route findings. If all rules fit in the current view and the console
understands every selector, you can preview enabling or disabling one rule.
The preview keeps the user's managed access in place. It sends no traffic
and saves no changes. Open the service from the device to test connectivity.

## Give a person or team access

In **Resources**, open **Catalog**. Add an enrolled device or
an address range within an approved route. Then add a service, for example
TCP port 443. Open the person or team in **People** and grant that service
on the resource. Check the result from the person's device.

**Private DNS names** shows the controller's directory for administrators.
It does not change a device's resolver settings or show what a particular
device can resolve.

## Review and apply team access

For automation, save a file like this as `access.json`. Substitute the
existing IDs from your network. Set `present` to `false` to remove a
relationship. Omitting a relationship leaves it alone.

```json
{
  "version": 1,
  "network_id": "<network>",
  "memberships": [
    {"team_id": "<team>", "user_id": "<user>", "present": true}
  ],
  "resource_grants": [
    {
      "subject_kind": "team",
      "subject_id": "<team>",
      "resource_id": "<resource>",
      "service_id": "<service>",
      "present": true
    }
  ]
}
```

Use a service principal with `acl.read` for the target network. Keep
the controller identity pins and CA fixed between review and apply.

```sh
access_request() {
  laneway controller "$@" --controller "$CONTROLLER_URL" --ca "$CA_FILE" \
    --controller-network-id "$CONTROLLER_NETWORK_ID" \
    --controller-service-id "$CONTROLLER_SERVICE_ID" \
    --admin-token-file "$TOKEN_FILE" --file access.json
}
access_request access-plan
```

Review the listed additions and removals. Copy `configuration_epoch` and
`manifest_sha256` from that result into `EPOCH` and `DIGEST`. Switch
`TOKEN_FILE` to a principal with both `acl.read` and `acl.manage`.

```sh
access_request access-apply --expected-configuration-epoch "$EPOCH" \
  --manifest-sha256 "$DIGEST"
```

If the file changes or the network moves ahead, plan again. After a timeout,
check the plan and audit log before retrying. An empty plan means the listed
relationships already match.

## Remove access

- To cancel an unused invitation, open **People** and expand **Enrollment invitations**.
- For one lost device, revoke that device under **Networks**.
- For a temporary suspension, open the person's **User details** and disable
  the account. Memberships, invitations and devices remain on file.
- For a departure, choose **Remove all access** in **User details**. Check
  the name and network before confirming. Re-enabling the account later
  will not restore revoked devices, memberships, grants or cancelled invitations.

See the [management API](../spec/management-api-v1.md#configuration-changes-and-enrollment)
for permissions and the effect of cached policy on revocation timing.

## Export the audit log

The console exports the filtered page you are viewing. To export all pages
for one network, give a service principal `audit.read` for that network.
Use the controller's trusted CA and identity pins. Store the access token in
a private file.

```sh
laneway controller audit-export \
  --controller "$CONTROLLER_URL" --ca "$CA_FILE" \
  --controller-network-id "$CONTROLLER_NETWORK_ID" \
  --controller-service-id "$CONTROLLER_SERVICE_ID" \
  --admin-token-file "$TOKEN_FILE" --network-id "$NETWORK_ID" \
  --out audit.ndjson
```

For a controller-wide export, replace `--network-id "$NETWORK_ID"` with
`--global` and use `audit.read_global`. You can filter by exact `--actor-id`
and `--action`. The time range includes `--since` and excludes `--before`.
Both take Unix seconds. For a reproducible cutoff, choose a past `--before`
value. Pages are separate reads, so events recorded during a run may need
a subsequent export. Deduplicate by event ID.

Each line is a JSON object with `version` set to 1 and `event` in the
[AuditEvent schema](../api/openapi/components.yaml). The command creates
a new file only after it reads the entire stream. It refuses to overwrite
an existing file. If a page exceeds the response limit, reduce `--limit`,
which controls events per request. The command prints the version, event
count and SHA-256 digest of the exact file bytes. Store that receipt separately
in a trusted location. A checksum alone cannot authenticate the controller
or detect changes someone made before the export.

## Routine control-plane work

```sh
sudo laneway control status
sudo laneway control backup
sudo laneway control update
```

`status` exits nonzero when a required service is unhealthy. On a Compose
install, `update` selects GitHub’s latest stable release. Pass an exact tag
such as `vX.Y.Z` to select a signed prerelease.

The updater verifies signatures, creates an encrypted backup, and starts the
candidate against a separate copy of controller state. If startup or
authenticated inventory fails, it restarts the previous release against the
original state. Schedule a maintenance window because both services stop
briefly. Changes accepted by a failed candidate are discarded. The command
reports the retained source volume and settings. Update the host CLI and
Compose templates separately.

Connector identities persist in named Docker volumes. Do not remove the volume
during an upgrade. From the Connector host, use the updater in the signed
Linux package to update a standard durable Connector:

```sh
sudo laneway-update-connector laneway-connector-office
```

Add `--version vX.Y.Z` to select an exact signed release. The updater accepts
newer releases for the current Connector runtime. It checks the candidate
against the existing identity without network access or volume writes, then
switches containers after those checks pass.

## Administrator lifecycle

The browser console uses revocable administrator sessions. The static root
bearer is reserved for bootstrap, recovery, root-token rotation, and deliberate
non-browser automation.

Open the console at the control-plane HTTPS origin on TCP `443`, for example
`https://lane.example.com/`. Port `8443` is the private controller endpoint and
will intentionally reject an ordinary browser TLS handshake.

### First owner and owner recovery

Run administrator lifecycle commands as root on the control-plane host:

```sh
sudo laneway control administrator bootstrap --username owner
sudo laneway control administrator recover --username owner
```

Bootstrap succeeds only before the first owner has been created. Recovery
requires the exact canonical username of an existing owner; matching is not
case-folded or prefix-based. Usernames are 3–64 lowercase ASCII bytes, begin and
end with a letter or digit, and may contain `.`, `_`, or `-` internally.

Both commands require a controlling terminal. If they are invoked through SSH,
allocate one explicitly. The command reads a valid UTF-8 password of 15–1024
bytes and its confirmation from `/dev/tty` with echo disabled. It does not read
the password from stdin and accepts no password or recovery-grant flag.
Passwords, grants, and bearer values are not placed in argv, environment
variables, lifecycle logs, or command output.

After prompting, the command obtains and immediately consumes a ten-minute,
one-use grant. If an attempt is interrupted before consumption, a retry
supersedes an inaccessible prior grant. If the controller commits consumption
but its response is lost, bootstrap is already complete and recovery has
already installed the new password; verify by signing in before deliberately
running recovery again. Successful bootstrap creates the first enabled owner.
Successful recovery replaces the owner password, re-enables the owner, and
atomically revokes all existing sessions and outstanding administrator
recovery grants. Neither operation creates a browser session, so sign in
normally afterward.

Only password-backed administrator sessions are supported. OIDC/SAML SSO and
SCIM are unavailable; leave them disabled. Never paste or otherwise expose the
root bearer in the browser.

### Root bearer automation and rotation

Controller CLI automation must read the bearer from its protected file:

```text
--admin-token-file DEPLOYMENT_DIR/generated/secrets/admin.token
```

The default deployment directory is `/opt/laneway`.

Do not copy the bearer into a command line or environment variable. Automation
should reopen the file for each invocation; restart any long-lived process that
cached the old value after rotation.

Encrypted recovery bundles contain the bearer that existed when each bundle
was created. After restoring any bundle, immediately rotate the root token and
create a fresh encrypted bundle. If suspected credential compromise prompted a
rotation, quarantine and retire pre-rotation bundles under the site's retention
policy instead of returning them to the recovery set.

Rotate the credential with:

```sh
sudo laneway control administrator root-token rotate
```

Rotation uses the same shared lifecycle lock as backup, restore, update,
upgrade, rollback, bootstrap, and recovery. It atomically publishes the
replacement at the existing token path and force-recreates only the controller.
On Rust, it checks the selected image digest and the read-only credential mount
before changing the token. Expect a brief control-plane interruption.

Protected progress and credential copies are kept under:

```text
DEPLOYMENT_DIR/generated/lifecycle/administrator-root-token-rotation/
```

Treat the entire directory as secret: do not print, copy, edit, or remove its
contents. Before the commit point, the wrapper attempts to leave the live
credential unchanged or restore and verify the prior credential. If automatic
restore, controller recreation, or proof cannot finish, it retains protected
state for a safe rerun instead of discarding either credential. Commit occurs
only after the new credential authenticates and the prior credential is
rejected. After that proof, rollback is forbidden: the new credential remains
authoritative even if completion auditing or cleanup fails.

Rerun the same rotation command after an interruption. It resumes the recorded
phase, completes a pending rollback, or republishes and verifies the committed
new credential before retrying completion. If it reports that the prior
credential was restored and verified, run it once more to begin a fresh
rotation. Successful completion removes the protected rotation directory.

## Client lifecycle

With one saved login, `laneway connect` remembers its domain. With several,
specify it. On Linux, run the Rust foreground client with `sudo` to create a
TUN interface and manage routes. Use `sudo laneway login` for the saved login
in that case. On macOS, continue to run `laneway login` and `laneway connect`
as your normal user.

```sh
sudo laneway login lane.example.com
sudo laneway connect lane.example.com
```

Use an ephemeral session when no identity should be saved:

```sh
sudo laneway connect lane.example.com --ephemeral
```

To borrow a systemd Linux host as a RAM-only Exit, use
`laneway control invite --name NAME --shared-host-exit` on the controller and
follow the generated immutable bootstrap command. See
[`ephemeral-shared-host-exit.md`](ephemeral-shared-host-exit.md) for the
security boundary, heartbeat/revocation timing, and cleanup behavior. Durable
Docker Exit Nodes remain the default.

Remove a saved login with `laneway logout lane.example.com`. This does not
revoke the device; revoke its NodeID at the controller when it is retired, lost,
or compromised.

Full-tunnel routing is never automatic. It requires an authorized Exit Node and
an explicit `--exit NAME`. The macOS client supports private split routes only.

## Managed Linux Nodes

Create a durable invitation on the control-plane host:

```sh
sudo laneway control invite --name server-one
```

Install Laneway on the Node, save the invitation code in a mode-`0600` file,
then enroll it:

```sh
sudo laneway node install lane.example.com --token-file ./laneway.code
sudo laneway node status
```

The command writes managed configuration and credentials, enables direct paths,
and starts the systemd unit. Use `--no-direct` for relay-only operation or
`--no-start` when another tool owns activation.

```sh
sudo laneway node peers
sudo laneway node routes
sudo laneway node renew
sudo laneway node uninstall
```

`node uninstall --keep-state` preserves `/var/lib/laneway`. Managed commands
refuse to remove files they do not own.

After a package update:

```sh
sudo systemctl restart lanewayd-rs
sudo laneway node status
```

## Monitoring

```sh
sudo laneway control status
sudo laneway node status -json
sudo laneway node peers
systemctl status laneway-relay laneway-controller lanewayd
journalctl -u laneway-relay --since '30 minutes ago' --no-pager
```

Node status reports addresses, routes, carrier, certificate and configuration
lease health, and Exit selection. Peer status reports `direct`, `relay-quic`,
`tcp-fallback`, or `disconnected`. Endpoint clients use the protected
[local daemon API v1](https://github.com/Doout/laneway/blob/main/docs/local-daemon-api-v1.md) behind these commands.

Alert on credentials approaching expiry, sustained relay throttling, loss of
all paths, cleanup failures, or an Exit Node whose forwarding/NAT readiness is
zero. Diagnostic listeners must remain on loopback; see the
[observability profile](https://github.com/Doout/laneway/blob/main/spec/observability-v1.md).

## Troubleshooting

### Cannot connect

1. Check system time and certificate validity.
2. Resolve the controller and relay names from the affected host.
3. Test controller TCP+UDP and relay UDP separately from relay TCP fallback.
4. If TCP works but QUIC does not, inspect UDP filtering, NAT timeouts, and MTU.
5. Restart after an intentional DNS endpoint change; addresses are pinned for
   the process lifetime.

### Connected but traffic fails

1. Compare `laneway node routes` with the approved control-plane route.
2. Confirm source and destination authorization.
3. Check Node and relay drop counters.
4. Check the host firewall on `lane0`.

Docker Connectors carry TCP and UDP, not ICMP. Test them with an application
connection rather than `ping`.

### Subnet routing fails

Confirm the advertised prefix and output interface, then inspect:

```sh
sudo nft list table inet laneway
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding
```

Routed mode needs a LAN return route to the overlay pool. NAT mode changes the
observed source but does not need that route. Never flush nftables; follow the
[nftables guide](https://github.com/Doout/laneway/blob/main/deploy/nftables/README.md) when recovery fails.

### Exit routing is wrong

Check the selected Exit and failure mode, native bypass routes, policy rule
`11000`, table `51820`, and `resolvectl` state for `lane0`. Disable the Exit and
confirm routes and DNS are restored:

```sh
sudo laneway node exit disable
```

Do not delete exit-intent or DNS ownership journals to force startup.

### Controller updates stop

Check controller QUIC/UDP reachability, mTLS identity, audit events, and the
configuration epoch. Services retain the last complete snapshot only until its
lease expires, then fail closed.

## Shutdown and crash recovery

Stop Nodes normally so they can restore routes, DNS, nftables, sysctls, and TUN
state:

```sh
sudo systemctl stop lanewayd-rs
```

After a crash, Laneway reclaims only exact state carrying its ownership markers.
If startup refuses recovery, stop every Laneway process, inspect the conflicting
objects, remove only confirmed Laneway residue, and restore the site's recorded
baseline.

### Stale control-plane lifecycle lock

A host crash or uncatchable process termination can leave the conservative
shared lock at:

```text
DEPLOYMENT_DIR/generated/lifecycle/operator.lock
```

The commands below use the default deployment directory, `/opt/laneway`.

Do not assume the lock is stale from its age. First coordinate with other
operators, inspect the process tree and protected state without reading file
contents, and check controller health:

```sh
sudo ps -ef --forest
sudo stat -c '%F %a %U:%G %n' \
  /opt/laneway/generated/lifecycle/operator.lock
sudo find /opt/laneway/generated/lifecycle -mindepth 1 -maxdepth 2 \
  -printf '%M %u:%g %p\n'
sudo laneway control status
```

Confirm that no `laneway-control`, recovery or upgrade helper, or related
Docker Compose child remains. Only when the exact lock path is a real, empty,
root-owned directory and the originating operation is known to have stopped,
remove it with the non-recursive command:

```sh
sudo rmdir -- /opt/laneway/generated/lifecycle/operator.lock
```

If `rmdir` refuses, stop and investigate; do not substitute recursive removal.
Never delete another object under `generated/lifecycle` to clear the lock. In
particular, if `administrator-root-token-rotation` exists, leave it intact,
remove only the confirmed stale lock, and rerun
`sudo laneway control administrator root-token rotate` so the recorded state
machine can recover safely.

Console, Relay, and Edge Connector containers run non-root with
read-only root filesystems. The full Exit Node alone needs `NET_ADMIN` and
`/dev/net/tun`, inside its own container namespace. Do not give it host
networking, the Docker socket, or privileged mode.

## Connect Twingate

Sign in as an owner on your Laneway controller or tenant hostname. Open
**Infrastructure → Network integrations → Twingate**. Enter the network subdomain and a **Read only**
token from **Settings → API** in the Twingate Admin Console. Choose
**Test and save**. If the token has IP restrictions, allow the controller's
outbound address.

Each Laneway tenant has its own connection. Laneway keeps the previous
connection if verification of a replacement fails. Use **Test saved connection**
to verify the credentials again, or **Disconnect** to remove them from Laneway.
To invalidate the token itself, revoke it in Twingate.

Owners can review Twingate resources and their addresses, remote networks,
and traffic policies on the same page. Select rows and copy the shortlist
for review.

### Connect to a resource through the Twingate bridge

The controller host needs a [Twingate gateway worker](https://github.com/Doout/laneway/blob/main/deploy/twingate-gateway/README.md).
In the Twingate Admin Console, create a **Read, Write & Provision** API token
and confirm that your Twingate plan includes Service Accounts. Save the token
under **Connection settings**. A read-only token remains sufficient for
inventory.

Use **Set up SSH access** in the resource’s **Laneway access** column for a private IPv4 host. Select
the **Laneway network**, **Permitted client**, and **SSH port**, then choose
**Enable access**. Laneway provisions a Twingate Service Account for the
selected resource, starts an unattended Twingate client on the gateway host,
and restricts Laneway access to the chosen client and TCP port.

An existing approved host route stays active during gateway setup. Before
withdrawing it, confirm that the gateway worker can reach the resource.
Laneway publishes the gateway route after the old route is withdrawn.

Under **Infrastructure → Integrations → Twingate**, the **Twingate bridge**
panel shows bridge health and recovery actions. **Online** means the connector
has an active path and the worker recently reached the configured TCP port.
SSH authentication still uses the destination host's credentials.

In **Resources**, the **Laneway access** column shows the permitted client,
network, and SSH port for the configured resource. Open **Connection instructions**
and run the command on that client using your SSH username. A
[rootless Laneway client](rootless.md) requires the SSH application to use
its authenticated local SOCKS5 proxy. **No bridge access** means the bridge
does not grant Laneway access to that resource. Twingate's own access rules
are independent.

Choose **Edit access** to switch the permitted client. Use **Remove access**
before configuring another resource, changing the Twingate network, or
disconnecting it. If the resource has disappeared from inventory, **Remove
bridge** is also available on the bridge panel. You can replace the API token
for the same Twingate network while the bridge runs.

Laneway keeps per-tenant integration state in the database's sibling
`<database>.integrations` directory. The API token is written to `twingate.json`
with mode `0600`. SQLite backups exclude this directory. Re-enter the token
after restoring to fresh storage and check the gateway before relying on the
route.
