import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { makeRequestKeys, unwrapSecret, wrapSecret, deriveKeys, encryptBlob, generateKeyString, parseKeyString } from '../extension/core.mjs'
import { SESSION_SYNC_ORIGIN, issuePairCode } from '../server/sync-server.mjs'
import { start, writeJson } from '../server/standalone.mjs'

// A standalone server on a free loopback port; home is its state dir.
async function boot({ log = () => {}, trustLogin = '', defaultRole } = {}) {
  const home = mkdtempSync(join(tmpdir(), 'css-'))
  const s = await start({ dir: home, port: 0, log, trustLogin, defaultRole })
  const close = s.close.bind(s)
  s.close = () => { close(); rmSync(home, { recursive: true, force: true }) }

  return { home, s, hub: `http://127.0.0.1:${s.address().port}` }
}
const pairCode = t => issuePairCode({ dir: t.home, writeJson })

test('session sync route: pairing, bearer auth, origin guard, ETag, If-Match, no plaintext on disk, quiet logs', async () => {
    const logs = []
  const t = await boot({ log: m => logs.push(m) })
  const url = `${t.hub}/api/hub/session-sync`
  const O = { Origin: SESSION_SYNC_ORIGIN }
  try {
    // pairing: wrong origin and wrong code are refused; the right pair gives a token, once
    const code = pairCode(t)
    assert.equal((await fetch(`${url}/pair`, { method: 'POST', body: JSON.stringify({ code }) })).status, 403)
    assert.equal((await fetch(`${url}/pair`, { method: 'POST', headers: O, body: JSON.stringify({ code: 'nope' }) })).status, 403)
    const paired = await fetch(`${url}/pair`, { method: 'POST', headers: O, body: JSON.stringify({ code }) })
    assert.equal(paired.status, 200)
    const { token } = await paired.json()
    assert.equal((await fetch(`${url}/pair`, { method: 'POST', headers: O, body: JSON.stringify({ code }) })).status, 403)
    const devices = readFileSync(join(t.home, 'devices.json'), 'utf8')
    assert.ok(!devices.includes(token), 'the token is stored hashed')
    const A = { Authorization: `Bearer ${token}` }

    // auth and origin guard
    assert.equal((await fetch(url)).status, 401)
    assert.equal((await fetch(url, { headers: { Authorization: `Bearer ${'0'.repeat(64)}` } })).status, 401)
    assert.equal((await fetch(url, { headers: A })).status, 404, 'no blob yet, no Origin on GET passes on the token')
    assert.equal((await fetch(url, { headers: { ...A, Origin: 'https://evil.test' } })).status, 403)
    assert.equal((await fetch(url, { method: 'PUT', headers: A, body: 'x' })).status, 403, 'PUT without Origin')
    assert.equal((await fetch(url, { method: 'PUT', headers: { ...A, Origin: 'https://evil.test' }, body: 'x' })).status, 403)
    assert.equal((await fetch(url, { method: 'DELETE', headers: A })).status, 403)
    assert.equal((await fetch(url, { method: 'PUT', headers: O, body: 'x' })).status, 401)
    const PH = { ...A, ...O }

    // a real blob: no cookie name or value in the stored file
    const keys = await deriveKeys(parseKeyString(generateKeyString()))
    const blob = await encryptBlob(keys, { v: 1, from: 'a', at: 1 }, { counter: 1, entries: { 'FAKE_NAME|x.test|/|': { cookie: { name: 'FAKE_NAME', value: 'FAKE_VALUE_123' } } }, sites: {} })
    const put = await fetch(url, { method: 'PUT', headers: PH, body: blob })
    assert.equal(put.status, 200)
    assert.equal(put.headers.get('etag'), '"1"')
    const file = join(t.home, 'session-sync.json')
    const stored = readFileSync(file, 'utf8')
    assert.ok(!stored.includes('FAKE_NAME') && !stored.includes('FAKE_VALUE_123'))
    assert.equal(statSync(file).mode & 0o777, 0o600)
    assert.ok(!existsSync(`${file}.tmp`))

    // a second first-write is refused; stale If-Match is 412; the right one wins
    assert.equal((await fetch(url, { method: 'PUT', headers: PH, body: blob })).status, 412)
    assert.equal((await fetch(url, { method: 'PUT', headers: { ...PH, 'If-None-Match': '*' }, body: blob })).status, 412)
    assert.equal((await fetch(url, { method: 'PUT', headers: { ...PH, 'If-Match': '"7"' }, body: blob })).status, 412)
    assert.equal((await fetch(url, { method: 'PUT', headers: { ...PH, 'If-Match': '"1"' }, body: blob })).status, 200)

    // GET: bytes back, ETag, 304
    const got = await fetch(url, { headers: A })
    assert.equal(got.status, 200)
    assert.equal(got.headers.get('etag'), '"2"')
    assert.equal(got.headers.get('access-control-allow-origin'), null)
    assert.deepEqual(Buffer.from(await got.arrayBuffer()), Buffer.from(blob))
    assert.equal((await fetch(url, { headers: { ...A, 'If-None-Match': '"2"' } })).status, 304)

    // reset with If-Match *, then DELETE
    assert.equal((await fetch(url, { method: 'PUT', headers: { ...PH, 'If-Match': '*' }, body: blob })).status, 200)
    assert.equal((await fetch(url, { method: 'DELETE', headers: PH })).status, 204)
    assert.equal((await fetch(url, { headers: A })).status, 404)
    assert.equal((await fetch(url, { method: 'PUT', headers: PH, body: blob })).status, 200, 'a deleted blob takes a first write again')
    assert.equal((await fetch(url, { method: 'POST', headers: PH, body: 'x' })).status, 405)

    // revoke: removing the entry from devices.json stops the token
    const devFile = join(t.home, 'devices.json')
    writeFileSync(devFile, JSON.stringify(JSON.parse(devices).filter(d => !d.ext)))
    assert.equal((await fetch(url, { headers: A })).status, 401)

    // logs hold sizes and status codes only
    assert.ok(logs.some(l => l.includes('session-sync')))
    const all = logs.join('\n')
    assert.ok(!all.includes(token) && !all.includes('FAKE_') && !all.includes('"1"') && !all.includes(Buffer.from(blob).toString('base64').slice(0, 20)))
  } finally { t.s.close() }
})

test('session sync route: a body over 16 MB is 413', async () => {
  const t = await boot()
  try {
    const code = pairCode(t)
    const url = `${t.hub}/api/hub/session-sync`
    const { token } = await (await fetch(`${url}/pair`, { method: 'POST', headers: { Origin: SESSION_SYNC_ORIGIN }, body: JSON.stringify({ code }) })).json()
    const r = await fetch(url, { method: 'PUT', headers: { Authorization: `Bearer ${token}`, Origin: SESSION_SYNC_ORIGIN }, body: Buffer.alloc(16 * 1024 * 1024 + 10) })
    assert.equal(r.status, 413)
  } finally { t.s.close() }
})



test('Tailscale login header: a match pairs with no code; mismatch, missing and flag off need the code', async () => {
  const logs = []
  const t = await boot({ trustLogin: 'owner@example.com', log: m => logs.push(m) })
  const off = await boot()
  const pair = (hub, headers, code = '') => fetch(`${hub}/api/hub/session-sync/pair`, { method: 'POST', headers: { Origin: SESSION_SYNC_ORIGIN, ...headers }, body: JSON.stringify({ code }) })
  const H = login => ({ 'Tailscale-User-Login': login })
  try {
    const ok = await pair(t.hub, H('owner@example.com'))
    assert.equal(ok.status, 200)
    const { token } = await ok.json()
    assert.equal((await fetch(`${t.hub}/api/hub/session-sync`, { headers: { Authorization: `Bearer ${token}` } })).status, 404, 'the token works')
    assert.equal((await pair(t.hub, H('other@example.com'))).status, 403)
    assert.equal((await pair(t.hub, H('owner@example.com.evil'))).status, 403)
    assert.equal((await pair(t.hub, {})).status, 403)
    assert.equal((await fetch(`${t.hub}/api/hub/session-sync/pair`, { method: 'POST', headers: H('owner@example.com'), body: '{}' })).status, 403, 'the Origin check stays')
    assert.equal((await pair(off.hub, H('owner@example.com'))).status, 403, 'flag off: the header means nothing')
    assert.equal((await pair(t.hub, {}, pairCode(t))).status, 200, 'a code still works with the flag on')
    const all = logs.join(' ')
    assert.ok(!all.includes('owner@example.com') && !all.includes(token))
  } finally { t.s.close(); off.s.close() }
})

test('key requests: need a token and the Origin; ask, approve, read back, delete, expire', async () => {
  const t = await boot()
  const url = `${t.hub}/api/hub/session-sync/key-requests`
  const O = { Origin: SESSION_SYNC_ORIGIN }
  try {
    for (const method of ['GET', 'POST', 'PUT', 'DELETE']) assert.equal((await fetch(method === 'PUT' || method === 'DELETE' ? `${url}/0123456789abcdef` : url, { method, headers: O, body: method === 'GET' ? undefined : '{}' })).status, 401, method)
    const { token } = await (await fetch(`${t.hub}/api/hub/session-sync/pair`, { method: 'POST', headers: O, body: JSON.stringify({ code: pairCode(t) }) })).json()
    const A = { Authorization: `Bearer ${token}` }
    const { pub, privateKey } = await makeRequestKeys()
    const post = body => fetch(url, { method: 'POST', headers: { ...A, ...O }, body: JSON.stringify(body) })
    assert.equal((await fetch(url, { method: 'POST', headers: A, body: '{}' })).status, 403, 'POST needs the Origin')
    assert.equal((await post({ name: '', pub })).status, 400)
    assert.equal((await post({ name: 'x', pub: 'short' })).status, 400)
    const { id } = await (await post({ name: 'node-1', pub })).json()
    const list = await (await fetch(url, { headers: A })).json()
    assert.deepEqual(list.map(r => [r.id, r.name, r.pub, r.wrapped]), [[id, 'node-1', pub, null]])

    const secret = crypto.getRandomValues(new Uint8Array(32))
    const wrapped = await wrapSecret(secret, pub)
    const put = body => fetch(`${url}/${id}`, { method: 'PUT', headers: { ...A, ...O }, body: JSON.stringify(body) })
    assert.equal((await put({ wrapped: 'not base64!' })).status, 400)
    assert.equal((await put({ wrapped })).status, 200)
    assert.equal((await put({ wrapped })).status, 404, 'answered once only')
    const [back] = await (await fetch(url, { headers: A })).json()
    assert.deepEqual(await unwrapSecret(privateKey, back.wrapped), secret)
    assert.ok(!readFileSync(join(t.home, 'key-requests.json'), 'utf8').includes(Buffer.from(secret).toString('base64')), 'no plain key on the hub')
    if (process.platform !== 'win32') assert.equal(statSync(join(t.home, 'key-requests.json')).mode & 0o777, 0o600)

    assert.equal((await fetch(`${url}/${id}`, { method: 'DELETE', headers: { ...A, ...O } })).status, 204)
    assert.deepEqual(await (await fetch(url, { headers: A })).json(), [])
    await post({ name: 'old', pub })
    const file = join(t.home, 'key-requests.json')
    writeFileSync(file, JSON.stringify(JSON.parse(readFileSync(file, 'utf8')).map(r => ({ ...r, at: Date.now() - 11 * 60 * 1000 }))))
    assert.deepEqual(await (await fetch(url, { headers: A })).json(), [], 'expired after ten minutes')
  } finally { t.s.close() }
})

// Hub CLI against a state dir: returns { status, out }.
const cli = (home, ...args) => {
  const r = spawnSync(process.execPath, [join(dirname(fileURLToPath(import.meta.url)), '..', 'server', 'standalone.mjs'), '--dir', home, ...args], { encoding: 'utf8', windowsHide: true })

  return { status: r.status, out: r.stdout + r.stderr }
}

test('roles: a receiver is refused writes (403) but reads, asks for the key and cannot approve; no role is a giver', async () => {
  const t = await boot()
  const url = `${t.hub}/api/hub/session-sync`
  const O = { Origin: SESSION_SYNC_ORIGIN }
  const pair = async (code, name) => (await (await fetch(`${url}/pair`, { method: 'POST', headers: O, body: JSON.stringify({ code, name }) })).json())
  try {
    const giver = await pair(pairCode(t), 'laptop')
    assert.equal(giver.role, 'giver')
    const rcode = cli(t.home, '--pair', '--role', 'receiver', '--name', 'kiosk').out.trim()
    const recv = await pair(rcode, 'ignored')
    assert.equal(recv.role, 'receiver')
    const G = { Authorization: `Bearer ${giver.token}`, ...O }
    const R = { Authorization: `Bearer ${recv.token}`, ...O }
    assert.equal((await fetch(url, { method: 'PUT', headers: G, body: 'blob' })).status, 200)
    assert.equal((await fetch(url, { method: 'PUT', headers: { ...R, 'If-Match': '*' }, body: 'x' })).status, 403)
    assert.equal((await fetch(url, { method: 'DELETE', headers: R })).status, 403)
    const got = await fetch(url, { headers: R })
    assert.equal(got.status, 200)
    assert.equal(got.headers.get('x-role'), 'receiver')
    assert.equal(await got.text(), 'blob', 'the receiver reads what the giver sent')

    // key handoff: a receiver asks, a giver approves, a receiver cannot approve
    const { pub } = await makeRequestKeys()
    const ask = await fetch(`${url}/key-requests`, { method: 'POST', headers: R, body: JSON.stringify({ name: 'kiosk', pub }) })
    assert.equal(ask.status, 200)
    const { id } = await ask.json()
    const wrapped = await wrapSecret(crypto.getRandomValues(new Uint8Array(32)), pub)
    assert.equal((await fetch(`${url}/key-requests/${id}`, { method: 'PUT', headers: R, body: JSON.stringify({ wrapped }) })).status, 403)
    assert.equal((await fetch(`${url}/key-requests/${id}`, { method: 'PUT', headers: G, body: JSON.stringify({ wrapped }) })).status, 200)

    // back-compat: an entry written before roles has no role and no name
    const f = join(t.home, 'devices.json')
    const list = JSON.parse(readFileSync(f, 'utf8'))
    writeFileSync(f, JSON.stringify(list.map(({ role, name, ...d }) => (role === 'receiver' ? { ...d, role, name } : d))))
    assert.equal((await fetch(url, { method: 'PUT', headers: { ...G, 'If-Match': '*' }, body: 'again' })).status, 200, 'no role is a giver')
  } finally { t.s.close() }
})

test('roles: a Tailscale-login device gets --default-role; the hub CLI lists, sets and revokes without showing secrets', async () => {
  const t = await boot({ trustLogin: 'owner@example.com', defaultRole: 'receiver' })
  const url = `${t.hub}/api/hub/session-sync`
  try {
    const r = await (await fetch(`${url}/pair`, { method: 'POST', headers: { Origin: SESSION_SYNC_ORIGIN, 'Tailscale-User-Login': 'owner@example.com' }, body: JSON.stringify({ name: 'vm' }) })).json()
    assert.equal(r.role, 'receiver')
    writeFileSync(join(t.home, 'devices.json'), JSON.stringify([{ ext: 'a'.repeat(64), at: 1 }, ...JSON.parse(readFileSync(join(t.home, 'devices.json'), 'utf8'))]))
    const list = cli(t.home, '--devices')
    assert.equal(list.status, 0)
    const rows = list.out.trim().split('\n').map(l => l.split('\t'))
    assert.deepEqual(rows.map(c => c.slice(0, 2)), [['device-1', 'giver'], ['vm', 'receiver']])
    assert.ok(!list.out.includes('aaaa') && !list.out.includes(r.token))
    assert.equal(cli(t.home, '--set-role', 'vm', 'giver').status, 0)
    assert.equal((await fetch(url, { method: 'PUT', headers: { Authorization: `Bearer ${r.token}`, Origin: SESSION_SYNC_ORIGIN }, body: 'x' })).status, 200, 'now a giver')
    assert.notEqual(cli(t.home, '--set-role', 'vm', 'boss').status, 0)
    assert.notEqual(cli(t.home, '--set-role', 'nobody', 'giver').status, 0)
    assert.equal(cli(t.home, '--revoke', 'vm').status, 0)
    assert.equal((await fetch(url, { headers: { Authorization: `Bearer ${r.token}` } })).status, 401, 'revoked')
    assert.equal(cli(t.home, '--devices').out.trim().split('\t')[0], 'device-1')
    assert.notEqual(cli(t.home, '--pair', '--role', 'boss').status, 0)
  } finally { t.s.close() }
})
