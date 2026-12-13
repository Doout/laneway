import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { prepareMacInvitation } from '../../web/src/lib/mac-invitation.ts'

const binary = process.argv[2]
const [code, verification] = execFileSync(binary, { encoding: 'utf8' }).trim().split(' ')
const network = '1'.repeat(32)
const origin = 'https://lane.example.org'
let requests = 0
globalThis.fetch = async (url, options) => {
  requests++
  assert.equal(url, '/.well-known/laneway/bootstrap.json')
  assert.equal(options.credentials, 'omit')
  assert.equal(options.redirect, 'error')
  return Response.json({ network_id: network, controller: { service_id: '2'.repeat(32) }, trust: { ca_pem: 'test-only' } })
}
await assert.rejects(prepareMacInvitation(code, 'bad', network, origin))
await assert.rejects(prepareMacInvitation(code, verification, network, 'http://lane.example.org'))
await assert.rejects(prepareMacInvitation('invalid', verification, network, origin))
assert.equal(requests, 0)
await assert.rejects(prepareMacInvitation(code, verification, '3'.repeat(32), origin))
const seal = await prepareMacInvitation(code, verification, network, origin)
const secret = 'A'.repeat(43)
const { token, fingerprint } = await seal(secret, 1800000900)
assert(!token.includes(secret))
execFileSync(binary, [token, fingerprint], { stdio: 'inherit' })
const fresh = await seal(secret, Math.floor(Date.now() / 1000) + 900)
execFileSync(process.argv[3], [fresh.token, fresh.fingerprint], { stdio: 'inherit' })
