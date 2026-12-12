# Laneway admin console

This React console manages the controller. The [desktop client](../docs/desktop-client.md)
manages the local node. The node forwards packets; neither UI does.

## Development

```sh
corepack pnpm install
corepack pnpm dev
```

The development server uses demo data. Choose a build mode:

```sh
# For a controller. No demo data.
corepack pnpm build:live

# For local review with sample data.
corepack pnpm build:demo
```

Both write to `dist/`. A build without a mode fails.

## Test the live console

Run these commands from the repository root on Linux or macOS with Rust,
OpenSSL 3 or later, Node 24 or later and pnpm on your path.

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web exec playwright install chromium
pnpm --dir web build:live
cargo build --locked --manifest-path rust/Cargo.toml -p laneway-controller --bin laneway-controller -p lanewayd-rs --bin lanewayd-rs
node web/scripts/live-controller.mjs
```

The test creates a temporary database, owner, CA and HTTPS listener on
loopback. Chromium requests invitations for a user device and a node. It checks
the installation commands and cancels both invitations. It also checks
a denied request, concurrent edits and a lost response after a successful
write. The CLI applies a reviewed membership change and verifies a paged
audit export. The test starts a fresh controller from the backup and checks
that the membership survived and the old automation token no longer works.
It removes the temporary directory on exit.
