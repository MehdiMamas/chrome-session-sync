#!/usr/bin/env node
// Runs the session sync server. Node only, no dependencies.
//   node server/standalone.mjs --pair [--dir D]                 print a one-time pairing code (valid 10 min) and exit
//   node server/standalone.mjs --pair --role receiver --name N  same, for a device that only receives (default role giver)
//   node server/standalone.mjs --devices | --set-role NAME giver|receiver | --revoke NAME   list or change paired devices, then exit
//   node server/standalone.mjs [--dir D] [--host H] [--port P] [--trust-tailscale-login L] [--default-role giver|receiver]
//                                                               serve (defaults: dir ./data, host 127.0.0.1, port 8787; port 0 picks a free one).
//     With --trust-tailscale-login, a pairing request carrying `Tailscale-User-Login: L` needs no code. Only safe behind `tailscale serve`
//     on loopback (it sets the header and strips forged ones), so the flag is refused for any other host.
// State lives in D: devices.json (hashed tokens), pair.json, key-requests.json (public keys and wrapped keys) and session-sync.json (the encrypted blob).
// Put it behind HTTPS (e.g. Tailscale Serve); the extension only talks plain http to loopback in its test mode.
import { createHash, timingSafeEqual } from 'node:crypto'
import { createServer } from 'node:http'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ROLES, createSessionSyncHandler, issuePairCode, roleOf } from './sync-server.mjs'

const BODY_MAX = 16 * 1024 * 1024 // room for All sites
export const readJson = (file, fallback) => { try { return JSON.parse(readFileSync(file, 'utf8')) } catch { return fallback } }
export const writeJson = (file, value) => {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  writeFileSync(file, `${JSON.stringify(value)}\n`, { mode: 0o600 })
}
export const tokenOk = (given, stored) => {
  if (typeof given !== 'string' || typeof stored !== 'string' || !given || !stored) return false
  const h = s => createHash('sha256').update(s).digest()

  return timingSafeEqual(h(given), h(stored))
}
// The body as a Buffer, or null when it is over the 2 MB cap.
const readRaw = req => new Promise(done => {
  const chunks = []
  let n = 0
  let over = false
  req.on('data', c => {
    n += c.length
    if (n > 64 * BODY_MAX) req.destroy()
    if (over) return
    if (n > BODY_MAX) { over = true; chunks.length = 0; return }
    chunks.push(c)
  })
  req.on('end', () => done(over ? null : Buffer.concat(chunks)))
  req.on('error', () => done(null))
})

export function start({ dir, host = '127.0.0.1', port = 8787, log = () => {}, trustLogin = '', defaultRole = 'giver' }) {
  const handler = createSessionSyncHandler({ dir, log, now: Date.now, readJson, writeJson, tokenOk, readRaw, trustLogin, defaultRole })
  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://x').pathname
    if (path !== '/api/hub/session-sync' && !path.startsWith('/api/hub/session-sync/')) { res.writeHead(404); return res.end() }
    handler(req, res, path).catch(() => { res.writeHead(500); res.end() })
  })

  return new Promise(ok => server.listen(port, host, () => ok(server)))
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const a = process.argv.slice(2)
  const opt = (name, d) => (a.includes(name) ? a[a.indexOf(name) + 1] : d)
  const dir = resolve(opt('--dir', 'data'))
  const devFile = `${dir}/devices.json`
  // Unnamed devices (paired before names existed) get device-N once, so names stay stable after a revoke.
  const named = () => readJson(devFile, []).map((d, i) => ({ ...d, name: d.name ?? `device-${i + 1}` }))
  const fail = m => { console.error(m); process.exit(2) }
  const roleArg = (flag, v) => { if (!ROLES.includes(v)) fail(`${flag} must be giver or receiver.`); return v }
  if (a.includes('--pair')) {
    console.log(issuePairCode({ dir, writeJson, role: roleArg('--role', opt('--role', 'giver')), name: opt('--name', '') }))
  } else if (a.includes('--devices')) {
    for (const d of named()) console.log(`${d.name}	${roleOf(d)}	${new Date(d.at).toISOString()}`)
  } else if (a.includes('--set-role') || a.includes('--revoke')) {
    const set = a.includes('--set-role')
    const name = opt(set ? '--set-role' : '--revoke', '')
    const list = named()
    if (!list.some(d => d.name === name)) fail(`No device named "${name}". Run --devices.`)
    if (set) {
      const role = roleArg('--set-role', a[a.indexOf('--set-role') + 2])
      writeJson(devFile, list.map(d => d.name === name ? { ...d, role } : d))
      console.log(`${name} is now a ${role}.`)
    } else {
      writeJson(devFile, list.filter(d => d.name !== name))
      console.log(`Revoked ${name}.`)
    }
  } else {
    const host = opt('--host', '127.0.0.1')
    const trustLogin = opt('--trust-tailscale-login', '')
    if (a.includes('--trust-tailscale-login') && (!trustLogin || !['127.0.0.1', 'localhost', '::1'].includes(host))) {
      console.error('--trust-tailscale-login needs a login and a loopback --host (run it behind tailscale serve).')
      process.exit(2)
    }
    const server = await start({ dir, host, port: Number(opt('--port', 8787)), log: m => console.log(m), trustLogin, defaultRole: roleArg('--default-role', opt('--default-role', 'giver')) })
    const { address, port } = server.address()
    console.log(`listening http://${address}:${port}`)
  }
}
