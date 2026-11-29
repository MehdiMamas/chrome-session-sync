// The session sync route: one encrypted blob in <dir>/session-sync.json, version = a counter; the server never sees a cookie.
// Auth is a per-device bearer token made by pairing (stored hashed in <dir>/devices.json as `ext`). PUT, DELETE and pairing need Origin = the
// pinned extension; a GET with an Origin must match too (Chrome sends none on a service-worker GET). No CORS headers; logs carry sizes and
// status codes only. Zero dependencies. A host such as server/standalone.mjs injects file access and the body reader.
import { createHash, randomBytes } from 'node:crypto'
import { mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

// The extension id is pinned by the `key` in extension/manifest.json (test/extension-id.test.mjs).
export const SESSION_SYNC_ORIGIN = 'chrome-extension://mblkfibdlfkahdlfobdodioffhihambj'
export const PAIR_MS = 10 * 60 * 1000
export const KEY_REQUEST_MS = 10 * 60 * 1000
const KEY_REQUESTS_MAX = 20
const KEYREQ = /\/key-requests(?:\/([0-9a-f]{16}))?$/

const sha = s => createHash('sha256').update(s).digest('hex')

export const ROLES = ['giver', 'receiver']
// An entry with no role (made before roles existed) is a giver.
export const roleOf = d => d.role ?? 'giver'

// Writes <dir>/pair.json with a one-time code (valid PAIR_MS) and returns the code.
export function issuePairCode({ dir, now = Date.now(), writeJson, role = 'giver', name = '' }) {
  const code = randomBytes(16).toString('hex')
  writeJson(`${dir}/pair.json`, { code, exp: now + PAIR_MS, role, name })

  return code
}

// Returns async (req, res, path) for the routes ending in /pair or anything else under the session-sync path.
// now is a function; readRaw(req) resolves a Buffer, or null when the body is over the cap.
export function createSessionSyncHandler({ dir, log, now, readJson, writeJson, tokenOk, readRaw, origin = SESSION_SYNC_ORIGIN, trustLogin = '', defaultRole = 'giver' }) {
  const syncFile = join(dir, 'session-sync.json')
  // The paired device this bearer token belongs to, or undefined.
  const syncDevice = req => {
    const t = /^Bearer ([0-9a-f]{64})$/.exec(String(req.headers.authorization ?? ''))?.[1]

    return t ? readJson(`${dir}/devices.json`, []).find(d => typeof d.ext === 'string' && tokenOk(sha(t), d.ext)) : undefined
  }
  const syncDone = (res, code, method, bytes, headers = {}, body = '') => {
    log(`session-sync ${method} ${code} ${bytes} bytes`)
    res.writeHead(code, { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers })

    return res.end(body)
  }
  const syncWrite = value => {
    mkdirSync(dirname(syncFile), { recursive: true, mode: 0o700 })
    writeFileSync(`${syncFile}.tmp`, `${JSON.stringify(value)}\n`, { mode: 0o600 })
    renameSync(`${syncFile}.tmp`, syncFile)
  }

  // Key handover: public keys and ciphertext only, so the hub never sees the shared key.
  const reqFile = `${dir}/key-requests.json`
  const keyRequests = async (req, res, id, role) => {
    const m = req.method
    const got = req.headers.origin
    if (m === 'GET' ? got !== undefined && got !== origin : got !== origin) return syncDone(res, 403, m, 0)
    const list = readJson(reqFile, []).filter(r => r.at > now() - KEY_REQUEST_MS)
    if (m === 'GET' && !id) {
      const body = JSON.stringify(list.map(({ id: i, name, pub, wrapped }) => ({ id: i, name, pub, wrapped })))

      return syncDone(res, 200, m, body.length, { 'Content-Type': 'application/json' }, body)
    }
    if (m === 'DELETE' && id) {
      writeJson(reqFile, list.filter(r => r.id !== id))

      return syncDone(res, 204, m, 0)
    }
    if (m !== 'POST' && m !== 'PUT') return syncDone(res, 405, m, 0)
    if (m === 'PUT' && role === 'receiver') return syncDone(res, 403, m, 0) // only givers approve
    const raw = await readRaw(req)
    if (!raw || raw.length > 2048) return syncDone(res, 413, m, 0)
    let body = {}
    try { body = JSON.parse(raw.toString('utf8')) } catch { /* bad body */ }
    if (m === 'POST' && !id) {
      const name = String(body.name ?? '').trim().slice(0, 64)
      if (!name || !/^[\w-]{87}$/.test(String(body.pub))) return syncDone(res, 400, m, raw.length)
      if (list.length >= KEY_REQUESTS_MAX) return syncDone(res, 429, m, raw.length)
      const made = randomBytes(8).toString('hex')
      writeJson(reqFile, [...list, { id: made, name, pub: body.pub, at: now(), wrapped: null }])

      return syncDone(res, 200, m, raw.length, { 'Content-Type': 'application/json' }, JSON.stringify({ id: made }))
    }
    if (m !== 'PUT' || !id || !/^[\w-]{1,512}$/.test(String(body.wrapped))) return syncDone(res, 400, m, raw.length)
    const target = list.find(r => r.id === id)
    if (!target || target.wrapped) return syncDone(res, 404, m, raw.length)
    target.wrapped = body.wrapped
    writeJson(reqFile, list)

    return syncDone(res, 200, m, raw.length)
  }

  return async (req, res, path) => {
    const m = req.method
    const got = req.headers.origin
    if (path.endsWith('/pair')) {
      if (m !== 'POST') return syncDone(res, 405, m, 0)
      if (got !== origin) return syncDone(res, 403, m, 0)
      const raw = await readRaw(req)
      // tailscale serve sets this header for the owner's own devices and strips forged copies; only trust it behind serve.
      const trusted = Boolean(trustLogin) && req.headers['tailscale-user-login'] === trustLogin
      let code = ''
      let asked = ''
      try { const b = JSON.parse(raw?.toString('utf8') ?? '{}'); code = String(b.code ?? ''); asked = String(b.name ?? '') } catch { /* bad body */ }
      const pairing = readJson(`${dir}/pair.json`, null)
      if (!trusted) {
        if (!pairing || pairing.exp < now() || !tokenOk(code, pairing.code)) return syncDone(res, 403, m, raw?.length ?? 0)
        rmSync(`${dir}/pair.json`, { force: true })
      }
      const token = randomBytes(32).toString('hex')
      const devices = readJson(`${dir}/devices.json`, [])
      const role = trusted ? defaultRole : ROLES.includes(pairing.role) ? pairing.role : 'giver'
      // a name is unique so --set-role and --revoke can find it
      const given = String((!trusted && pairing.name) || asked || 'device').trim().slice(0, 64) || 'device'
      let name = given
      for (let i = 2; devices.some((d, n) => (d.name ?? `device-${n + 1}`) === name); i++) name = `${given}-${i}`
      writeJson(`${dir}/devices.json`, [...devices, { ext: sha(token), at: now(), role, name }])

      return syncDone(res, 200, m, 64, { 'Content-Type': 'application/json' }, JSON.stringify({ token, role }))
    }
    const device = syncDevice(req)
    if (!device) return syncDone(res, 401, m, 0)
    const role = roleOf(device)
    res.setHeader('X-Role', role)
    const kr = KEYREQ.exec(path)
    if (kr) return keyRequests(req, res, kr[1], role)
    if (m === 'GET' ? got !== undefined && got !== origin : (m === 'PUT' || m === 'DELETE') && got !== origin) return syncDone(res, 403, m, 0)
    if (m !== 'GET' && m !== 'PUT' && m !== 'DELETE') return syncDone(res, 405, m, 0)
    if (m === 'GET') {
      const cur = readJson(syncFile, null)
      if (!cur?.blob) return syncDone(res, 404, m, 0)
      const etag = `"${cur.rev}"`
      if (req.headers['if-none-match'] === etag) return syncDone(res, 304, m, 0, { ETag: etag })
      const body = Buffer.from(cur.blob, 'base64')

      return syncDone(res, 200, m, body.length, { ETag: etag, 'Content-Type': 'application/octet-stream' }, body)
    }
    if (role === 'receiver') return syncDone(res, 403, m, 0) // a receiver never writes
    // From here no await between the compare and the write, so two PUTs cannot both win.
    if (m === 'DELETE') {
      const cur = readJson(syncFile, { rev: 0 })
      syncWrite({ rev: cur.rev + 1, blob: null })

      return syncDone(res, 204, m, 0)
    }
    const body = await readRaw(req)
    if (!body) return syncDone(res, 413, m, 0)
    if (!body.length) return syncDone(res, 400, m, 0)
    const cur = readJson(syncFile, { rev: 0, blob: null })
    const ifMatch = req.headers['if-match']
    const ok = ifMatch === '*' || (ifMatch === undefined || req.headers['if-none-match'] === '*' ? !cur.blob : ifMatch === `"${cur.rev}"`)
    if (!ok) return syncDone(res, 412, m, body.length)
    syncWrite({ rev: cur.rev + 1, blob: body.toString('base64') })

    return syncDone(res, 200, m, body.length, { ETag: `"${cur.rev + 1}"` })
  }
}
