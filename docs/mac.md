# Laneway for Mac preview

Laneway runs in the menu bar on macOS 14 or later. You need a Mac administrator
to approve network changes. Once you connect, you can use your usual browser,
file manager or SSH client.

## Join a network

1. Install the package for your Mac and open Laneway in Applications.
2. Click the shield in the menu bar. Choose **Copy pairing code** and send
   the code to your network administrator. Keep Laneway open.
3. Call your administrator and read the three groups of characters under
   **Pairing code copied**. They will send you an invitation link. Open it
   or copy it and choose **Paste invitation**.
4. Check the network address. Ask your administrator to read the second code
   to you. If the address or code differs, cancel. Otherwise select **The network
   and code match**, choose **Join network** and approve the macOS prompt.
5. If your administrator is reviewing this Mac, wait for them to grant
   access and choose **Refresh services**. Open a service they shared. **Connected** means Laneway has a working
   network path and a valid policy. It cannot tell you whether the site is up.

The switch next to your network name connects or disconnects this Mac.
When connected, click a service to see its ports and addresses. Use the
magnifying glass to search by name, address or port. Click an address to
copy it. For an SMB share, open Finder, press Command-K and enter
`smb://` followed by the address.

The list shows named services your administrator has shared with this Mac
on enrolled devices. It excludes subnet ranges and access granted only by
firewall rules. Laneway uses the Mac's device certificate to refresh the
list while it's open. Each result lasts at most 30 seconds. Disconnecting
or a failed refresh clears the list. Your Mac's DNS settings stay the same.

Open **More** to copy this Mac's address or change settings. **Connection
details** shows network and device IDs, assigned addresses, selected routes,
expiry dates and the path your traffic takes. These details disappear when
Laneway stops receiving updates from the network service.

For help, open **More** and choose **Support summary**. Check the text before copying it.
The summary includes the version, path, route count and certificate renewal
status. Addresses, network and device IDs, route prefixes and secrets stay
out of the summary. Nothing is sent automatically.

To switch networks, disconnect, click the network name and choose another one.
To join another network, disconnect and choose **Add network**. Laneway
starts disconnected, even if you turn on **Open at login**. During an
active session, it tries to restore a lost connection.

After sleep, the menu clears the connection details. It waits for a new
report from the runtime before showing **Connected** again. Reports expire
after four seconds or when the policy, certificate or session expires,
whichever comes first. Install the app and runtime from the same package.
An older runtime may omit the report time and leave the menu waiting.

Turn on **Connection alerts** under **More** to get a local notification if a
connection ends unexpectedly, cleanup fails or reconnection takes more
than ten seconds. After a prolonged interruption, Laneway also tells you
when the connection returns. Alerts omit network names and addresses.

Quitting asks the runtime to disconnect first. If cleanup fails, the menu
stays open and warns you. If disconnecting takes more than 15 seconds,
Laneway cancels the quit request and waits for the runtime to finish.
Ask your administrator to check private routes if the warning persists.

If you quit before joining, send your new pairing code and ask for another
link. The old link needs the private key that Laneway discarded when you quit.

## Invite someone

[Set up the controller and Connector](../README.md#quick-start) first. Check
that HTTPS discovery works at the console address and that the network has
a relay and an approved private route.

1. Open **Devices → Add device → Pair a Mac**. Choose the owner or add
   a person, then name the Mac and paste their pairing code.
2. Verify the user's identity over a separate channel. Enter the check code
   they read to you.
3. Under **Access after sign-in**, choose **Start with no grants** to limit
   this Mac after enrollment, or **Follow owner access** to include every
   current and future personal and team grant. If the choice is missing,
   [enable device limits](operations.md#enable-device-limits-on-an-existing-controller)
   before issuing a restricted invitation.
4. Select **Create Mac invitation** and send the link privately. It works
   once and expires 15 minutes after issue. Read the second code to the
   user so they can compare it before joining.
5. Once the Mac joins, choose **Review device access → Edit access**.
   Select the grants it needs and save. You can also open the Mac under
   **Devices** to [change its access later](operations.md#limit-access-for-one-device).

If a connection drops during enrollment, check the user's devices and revoke
any unused identity before issuing a replacement. When someone retires a Mac,
revoke it on the controller. **Forget network** only removes the local login.

## What the Mac trusts

The controller issues identities and decides which services the user can reach.
An invitation adds no grants, routing privileges or exit permissions. If the
controller goes offline, the last valid policy can remain in effect until its
lease expires. Ordinary internet traffic stays outside Laneway.

The Mac generates a P-256 key in memory. The console checks the first 48 bits
of the public key's SHA-256 digest before it requests a remembered login for
the user. Anyone with the public pairing code can create a different link.
The second check covers the encrypted invitation and helps the user detect
a substitution.

Web Crypto and CryptoKit derive an AES-256-GCM key with ECDH and HKDF-SHA256.
They use the sender's uncompressed public key as salt and
`laneway.mac.invite.v1` as context. The link contains that public key, a
12-byte nonce, the ciphertext and its authentication tag.

The app sends the decrypted invitation to Rust over a pipe. Before redeeming
the token, Rust checks the network ID, controller service ID and CA digest
against fresh HTTPS discovery. The console and the Mac both handle the
plaintext token. The controller still accepts bearer tokens, including
through the CLI. Pairing does not prove hardware identity.

Rust stores node keys in owner-only files under
`~/Library/Application Support/Laneway/Mac/profiles`, separate from CLI logins.
The Mac account and root can read those files. This preview does not use
Keychain or hardware-backed keys.

Only the utun helper needs administrator approval. It receives no node keys.
The client checks that the helper runs as root. The helper checks the client
process ID. It restricts new and updated routes to RFC 1918, carrier-grade NAT
and IPv6 unique-local addresses. The app cannot select an exit node.

## Build and verify

On a Mac with Swift, Rust and Node 24, run these commands at the repository root.

```sh
sh macos/test.sh
cargo test --manifest-path rust/Cargo.toml --locked -p lanewayd-rs --lib --bin lanewayd-rs
sh macos/package.sh
```

The local package in `dist/` targets the build Mac's architecture. Use it
for development only. CI does not publish packages.

For distribution, set `VERSION`, `BUILD_NUMBER`, `MAC_SIGN_IDENTITY`,
`MAC_INSTALLER_IDENTITY` and `MAC_NOTARY_PROFILE`. The script signs the app,
runtime and installer. It submits the installer to Apple, staples the ticket
and checks the result with Gatekeeper.

Before release, use a clean Mac and a disposable network. Check the signing
identity and try both approving and cancelling the prompt. Test an allowed
service and a denied one. Revoke access and check what happens when the lease
expires. Test sleep, wake and network changes. Verify that private routes
disappear after both a normal quit and a forced exit.
