const utf8 = new TextEncoder()

function encode(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')
}

async function digest(bytes: Uint8Array<ArrayBuffer>) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), value => value.toString(16).padStart(2, '0')).join('')
}

// Prepare and verify the recipient and discovery data before requesting a one-use token.
export async function prepareMacInvitation(code: string, verification: string, network: string, origin: string) {
  const controller = new URL(origin)
  if (controller.protocol !== 'https:' || controller.origin !== origin || !crypto.subtle) {
    throw new Error('Open the console over HTTPS to invite a Mac.')
  }
  const match = /^mac1\.([a-zA-Z0-9_-]{87})$/.exec(code.trim())
  if (!match) throw new Error('Paste the complete pairing code from Laneway on the Mac.')
  const raw = Uint8Array.from(atob(match[1].replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0))
  if (encode(raw) !== match[1]) throw new Error('Invalid pairing code.')
  if ((await digest(raw)).slice(0, 12) !== verification.toLowerCase().trim()) {
    throw new Error('The verification characters do not match. Check it with the person by phone or in person.')
  }
  const recipient = await crypto.subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-256' }, false, [])
  const sender = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  const ephemeral = new Uint8Array(await crypto.subtle.exportKey('raw', sender.publicKey))
  const secret = await crypto.subtle.deriveBits({ name: 'ECDH', public: recipient }, sender.privateKey, 256)
  const material = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey'])
  const key = await crypto.subtle.deriveKey({
    name: 'HKDF', hash: 'SHA-256', salt: ephemeral, info: utf8.encode('laneway.mac.invite.v1'),
  }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt'])

  const response = await fetch('/.well-known/laneway/bootstrap.json', {
    credentials: 'omit', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(10000),
  })
  if (!response.ok) throw new Error('Controller discovery is unavailable.')
  const metadata = await response.json()
  const service = metadata?.controller?.service_id
  const pem = metadata?.trust?.ca_pem
  if (metadata?.network_id !== network || !/^[0-9a-f]{32}$/.test(service) || typeof pem !== 'string' || !pem) {
    throw new Error('Open the console on the selected network’s controller hostname.')
  }
  const ca = await digest(utf8.encode(pem))
  return async (token: string, expires: number) => {
    if (!/^[\w-]{43}$/.test(token) || !Number.isSafeInteger(expires)) throw new Error('Invalid enrollment response.')
    const payload = utf8.encode(JSON.stringify({ domain: controller.host, network, service, ca, token, expires }))
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, payload)
    const envelope = new Uint8Array([...ephemeral, ...iv, ...new Uint8Array(sealed)])
    return {
      kind: 'mac' as const,
      token: `laneway://join/v1/${encode(envelope)}`,
      fingerprint: (await digest(envelope)).slice(0, 12).toUpperCase(),
    }
  }
}
