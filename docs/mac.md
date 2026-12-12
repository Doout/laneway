# Laneway for Mac preview

This menu bar app needs macOS 14 or later and an administrator who can approve
network changes on the Mac. Use a controller running the matching live console
with HTTPS discovery, a relay, and an approved private route. Check the
[deployment guide](../README.md#quick-start) for server and Connector setup.

## Connect a Mac

1. Install the matching Mac package and open **Laneway** from Applications.
   Click the shield in the menu bar and choose **Copy Pairing Code**. Send
   the code to your administrator and keep the app running.
2. The administrator opens **People**, reviews the person's direct and team
   grants and chooses **Enroll node**. Enter a device name, choose
   **Laneway for Mac** and paste the code. Verify the person over a separate
   trusted channel and enter the 12 characters shown on their Mac.
3. Choose **Create Mac invitation** and share the encrypted link privately.
   The invitation works once and expires in 15 minutes. The Mac can open the
   link or choose **Paste Invitation**. Verify the controller name and compare
   the new confirmation characters with the administrator before joining.
4. Choose **Confirm and Join** and approve the macOS network request. Use a
   normal app to reach a permitted service. Test a real service independently.
   **Connected** confirms an active path and current credentials and policy.
   Individual services can still be unavailable or denied.

Use the shield to disconnect, switch saved networks, or open settings to add
another network or start Laneway at login. Starting the app leaves it
disconnected. Transport recovery runs inside an active session. After a session
ends, select **Connect** again. Quitting ends the session.

If pairing fails after restarting the app, ask for a new invitation using the
new pairing code. If joining was interrupted, check the enrolled nodes and
revoke an unused identity before trying again. **Forget Network** removes
the local login. Revoke the device on the controller when retiring a Mac.

## Access boundaries

- Pairing uses a fresh, in-memory P-256 recipient key. The console verifies
  the first 48 bits of its SHA-256 fingerprint before requesting a remembered,
  user-bound enrollment. It requests no routing or exit capabilities and adds
  no grants. Review existing permissions before issuing the invitation.
- Web Crypto and CryptoKit use ephemeral ECDH and HKDF-SHA256 with the
  sender's uncompressed public key as salt and `laneway.mac.invite.v1` as
  context. The URL carries that public key, a 12-byte nonce and AES-256-GCM
  ciphertext with its tag. The second comparison covers the entire envelope.
  Encryption protects the handoff. Anyone with the public code can construct
  a different invitation, so both human checks matter.
- The app passes the decrypted invitation to its Rust process on a pipe. It
  checks the network, controller service ID and CA digest against fresh HTTPS
  discovery before redemption. The existing controller sees a one-use bearer
  token. Compromise of the issuing console or endpoint can expose that token.
  This is not hardware attestation or a server-side pairing requirement for
  other enrollment methods.
- Rust generates the node identity locally and stores it in owner-only files
  under `~/Library/Application Support/Laneway/Mac/profiles`. These files are
  separate from CLI logins. The Mac account and root remain trusted. Keychain
  protection and hardware-backed node keys are outside this preview.
- The installer places the runtime in a dedicated root-owned directory. Only
  the typed network helper runs with administrator approval. It receives no
  keys. Its one-session socket checks the owner process ID and root peer.
  It permits RFC 1918, carrier-grade NAT and IPv6 unique-local prefixes only,
  including on route updates. Public routes and exit nodes are unsupported.
  The app uses the existing utun helper. It requires no persistent sudo rule.
- The controller remains trusted to issue identities and authorize traffic.
  The Mac can use the person's existing grants, subject to controller policy
  and lease expiry. A controller outage may leave the last valid policy in
  effect until expiry. This app does not block ordinary non-Laneway traffic.

## Build and verify

On a Mac with Swift, Rust and Node 24, run from the repository root.

```sh
sh macos/test.sh
cargo test --manifest-path rust/Cargo.toml --locked -p lanewayd-rs --lib --bin lanewayd-rs
sh macos/package.sh
```

The local package in `dist/` targets the build machine's architecture.
It is for development only. The public distribution path requires
`MAC_SIGN_IDENTITY`, `MAC_INSTALLER_IDENTITY` and `MAC_NOTARY_PROFILE`
together. Set `VERSION` and `BUILD_NUMBER` for the release. The script signs,
submits, staples and assesses the package when configured. No package is
published by CI.

Before distribution, install on a clean Mac, verify the signing identity,
test approval and cancellation, confirm one permitted service and one denied
service, revoke access, check lease expiry, sleep and wake, switch networks,
and verify that quit and unexpected app termination restore routes. Use a
disposable controller and test network.
