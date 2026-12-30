// Run the live build against a new loopback controller with one-use credentials.
import assert from 'node:assert/strict'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { createHash, randomBytes, X509Certificate } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { request } from 'node:https'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { setTimeout as wait } from 'node:timers/promises'

const web = resolve(import.meta.dirname, '..')
const binaries = resolve(web, '../rust/target/debug')
const controller = join(binaries, 'laneway-controller')
const network = randomBytes(16).toString('hex')
const service = randomBytes(16).toString('hex')
const root = randomBytes(32).toString('hex')
const password = randomBytes(24).toString('hex')
const socket = createServer().listen(0, '127.0.0.1')
await once(socket, 'listening')
const address = `127.0.0.1:${socket.address().port}`
socket.close()
const origin = `https://${address}`
const cwd = mkdtempSync(join(tmpdir(), 'laneway-console-'))
const file = name => join(cwd, name)
const write = (name, value) => writeFileSync(file(name), value, { mode: 0o600, flag: 'wx' })
const run = (bin, ...args) => execFileSync(bin, args, { cwd, encoding: 'utf8' })
const hash = data => createHash('sha256').update(data)

function certificates() {
  const key = ['-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes']
  run('openssl', 'req', ...key, '-x509', '-subj', '/CN=Test CA', '-days', '1', '-keyout', 'ca.key',
    '-out', 'ca.pem', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
    '-addext', 'keyUsage=critical,keyCertSign', '-addext', 'subjectKeyIdentifier=hash')
  run('openssl', 'req', ...key, '-subj', '/CN=localhost', '-keyout', 'tls.key', '-out', 'tls.csr')
  write('extensions', `subjectAltName=IP:127.0.0.1,DNS:localhost,URI:spiffe://laneway/network/${network}/controller/${service}
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
authorityKeyIdentifier=keyid:always
`)
  run('openssl', 'x509', '-req', '-in', 'tls.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
    '-CAcreateserial', '-days', '1', '-out', 'tls.pem', '-extfile', 'extensions')
  const cert = new X509Certificate(readFileSync(file('tls.pem')))
  return hash(cert.publicKey.export({ type: 'spki', format: 'der' })).digest('base64')
}

function call(path, data, bootstrap = false) {
  const headers = bootstrap ? { Origin: origin } : { Authorization: `Bearer ${root}` }
  const body = data && JSON.stringify(data)
  if (body) headers['Content-Type'] = 'application/json'
  return new Promise((resolve, reject) => {
    const req = request(origin + '/v1/admin/' + path, {
      ca: readFileSync(file('ca.pem')), method: body ? 'POST' : 'GET', headers, agent: false,
    }, async response => {
      try {
        let text = ''
        for await (const chunk of response) text += chunk
        if (response.statusCode >= 300) throw new Error(`${path} returned ${response.statusCode}`)
        resolve(text ? JSON.parse(text) : {})
      } catch (err) { reject(err) }
    })
    req.on('error', reject)
    req.setTimeout(5000, () => req.destroy(new Error('Controller timeout')))
    req.end(body)
  })
}

async function serve(database, check) {
  const child = spawn(controller, ['serve', database, address, 'tls.pem', 'tls.key',
    '--root-token-file', 'root.token', '--node-issuer', 'ca.pem', 'ca.key', '3600',
    '--node-client-ca', 'ca.pem', '--console-dir', join(web, 'dist')], { cwd, stdio: 'inherit' })
  await once(child, 'spawn')
  try {
    for (let i = 0; ; i++) {
      try { await call('networks?limit=1'); break }
      catch (error) {
        if (error.code !== 'ECONNREFUSED' || i >= 100 || child.exitCode !== null) throw error
        await wait(50)
      }
    }
    await check()
  } finally {
    if (child.exitCode === null && !child.signalCode) {
      const stopped = once(child, 'exit')
      child.kill()
      await stopped
    }
  }
}

const client = file('laneway')
const connection = ['--controller', origin, '--controller-network-id', network, '--controller-service-id', service,
  '--ca', file('ca.pem')]
const options = [...connection, '--admin-token-file', file('access.token')]
const plan = ['controller', 'access-plan', ...options, '--file', file('access.json')]
async function checkAutomation() {
  const principal = await call('service-principals', {
    name: 'access-automation', all_networks: false, network_ids: [network], permissions: ['acl.read', 'acl.manage', 'audit.read'],
  })
  const token = await call(`service-principals/${principal.principal_id}/tokens`,
    { label: 'Test', expires_at_unix_seconds: Math.floor(Date.now() / 1000) + 600 })
  write('access.token', token.access_token)
  const { team_id } = await call(`networks/${network}/teams`, { name: 'Support' })
  const { user_id } = await call(`networks/${network}/users`, { name: 'Alex' })
  write('access.json', JSON.stringify({ version: 1, network_id: network,
    memberships: [{ team_id, user_id, present: true }], resource_grants: [] }))
  const preview = JSON.parse(run(client, ...plan))
  assert.equal(preview.changed, true)
  assert.deepEqual(JSON.parse(run(client, ...plan)), preview)
  const apply = ['controller', 'access-apply', ...options, '--file', file('access.json'),
    '--expected-configuration-epoch', String(preview.configuration_epoch), '--manifest-sha256']
  const mismatch = spawnSync(client, [...apply, '0'.repeat(64)], { cwd, encoding: 'utf8' })
  assert.equal(mismatch.status, 1)
  assert.match(mismatch.stderr, /review the current manifest/)
  assert.equal(JSON.parse(run(client, ...apply, preview.manifest_sha256)).changed, true)
  assert.equal(JSON.parse(run(client, ...plan)).changed, false)
  const receipt = JSON.parse(run(client, 'controller', 'audit-export', ...options,
    '--network-id', network, '--limit', '2', '--out', file('events.ndjson')))
  const log = readFileSync(file('events.ndjson'))
  assert.equal(hash(log).digest('hex'), receipt.sha256)
  const events = log.toString().trim().split('\n').map(line => JSON.parse(line).event)
  assert.ok(events.length > 2 && events.length === receipt.events)
  assert.ok(events.some(event => event.actor_id === principal.principal_id))
}

try {
  const pin = certificates()
  write('root.token', root)
  symlinkSync(join(binaries, 'lanewayd-rs'), client)
  run(controller, 'init', 'main.db', 'tls.pem', 'Smoke', '100.96.0.0/16')
  await serve('main.db', async () => {
    const { grant } = await call('auth/bootstrap-grants', {})
    await call('auth/bootstrap', { username: 'owner', password, grant }, true)
    const base = 'networks/' + network
    const { user_id } = await call(base + '/users', { name: 'Morgan' })
    const invite = await call('enrollment-tokens', { network_id: network, requested_name: 'Office',
      expires_at_unix_seconds: Math.floor(Date.now() / 1000) + 600 })
    write('office.token', invite.enrollment_token)
    run(client, 'join', ...connection, '--name', 'Office', '--token-file', file('office.token'),
      '--out-key', file('office.key'), '--out-cert', file('office.crt'), '--out-wireguard-key', file('office.wg'))
    const [office] = (await call(base + '/nodes')).nodes
    const resource = await call(base + '/resources', { name: 'Office files', target_kind: 'node', node_id: office.node_id })
    const files = await call(base + '/services', { name: 'Files', protocol: 'tcp', ports: [{ first: 445, last: 445 }] })
    const subject = { subject_kind: 'user', subject_id: user_id }
    await call(base + '/access-grants', { ...subject, target_kind: 'network' })
    const named = await call(base + '/resource-access-grants', { ...subject, resource_id: resource.resource_id, service_id: files.service_id })
    execFileSync('pnpm', ['exec', 'playwright', 'test', 'e2e/live-controller.spec.ts'], {
      cwd: web, stdio: 'inherit', env: { ...process.env, NODE_EXTRA_CA_CERTS: file('ca.pem'), LANEWAY_LIVE_E2E_URL: origin,
        LANEWAY_LIVE_E2E_OFFICE: office.ipv4_address, LANEWAY_LIVE_E2E_LOCAL_PIN: pin, LANEWAY_LIVE_E2E_NETWORK_ID: network,
        LANEWAY_LIVE_E2E_USERNAME: 'owner', LANEWAY_LIVE_E2E_PASSWORD: password },
    })
    const after = await call(base + '/access-subjects')
    assert.deepEqual(after.device_limits.map(item => item.grant_ids), [[named.grant_id]])
    await checkAutomation()
    run(controller, 'backup', 'main.db', 'snapshot.db')
  })
  run(controller, 'restore', 'snapshot.db', 'restored.db')
  await serve('restored.db', async () => {
    const inventory = await call(`networks/${network}/access-subjects`)
    assert.equal(inventory.memberships.length, 1)
    assert.equal(inventory.device_limits.length, 1)
    assert.deepEqual(inventory.device_limits[0].grant_ids, [inventory.resource_grants[0].grant_id])
    const rejected = spawnSync(client, plan, { cwd, encoding: 'utf8' })
    assert.equal(rejected.status, 1)
    assert.match(rejected.stderr, /ERROR_CODE_UNAUTHENTICATED/)
  })
  process.stdout.write('Verified access changes, audit export, restore and service token revocation.\n')
} finally {
  rmSync(cwd, { recursive: true, force: true })
}
