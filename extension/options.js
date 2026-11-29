import { ALL_SITES, normalizeHubUrl, normalizeSite } from './core.mjs'

const $ = id => document.getElementById(id)
// A service worker from before an update has no handler for a new message and replies undefined; turn that into a readable error.
const STALE = 'The extension was updated: reload it at chrome://extensions'
const send = async m => (await chrome.runtime.sendMessage(m)) ?? { error: STALE }
const say = (text, bad = false) => { $('msg').textContent = text; $('msg').className = bad ? 'bad' : 'ok' }
const originsOf = site => site === ALL_SITES ? ['https://*/*', 'http://*/*'] : [`https://${site}/*`, `https://*.${site}/*`, `http://${site}/*`, `http://*.${site}/*`]
let testMode = false

async function render() {
  const s = await send({ type: 'get-state' })
  if (s.error) return say(s.error, true)
  testMode = s.testMode
  if (document.activeElement !== $('hub')) $('hub').value = s.hubUrl
  $('paired').textContent = s.paired ? 'Paired with the hub.' : 'Not paired yet.'
  $('role').textContent = s.role === 'receiver' ? 'Role: receiver (gets sign-ins, never sends)' : 'Role: giver (sends and gets sign-ins)'
  $('hasKey').textContent = s.hasKey ? 'A key is set on this machine.' : 'No key on this machine yet.'
  $('askBox').hidden = s.hasKey || !s.paired
  $('askKey').disabled = s.keyWait
  $('waiting').textContent = s.keyWait ? 'Waiting for a device that has the key to approve this one...' : ''
  $('requestsBox').hidden = !s.canApprove
  if (!$('devName').value) $('devName').value = `Chrome on ${navigator.userAgentData?.platform || navigator.platform}`
  $('days').textContent = s.sessionDays
  const list = $('sites')
  list.replaceChildren(...s.sites.map(x => {
    const li = document.createElement('li')
    const name = document.createElement('span')
    const label = x.site === ALL_SITES ? 'All sites (not Google or Microsoft sign-in)' : x.site
    name.textContent = x.granted ? label : `${label} (needs your click on this machine)`
    const b = document.createElement('button')
    b.textContent = x.granted ? 'Remove' : 'Allow'
    b.onclick = async () => {
      if (x.granted) await send({ type: 'remove-site', site: x.site })
      else if (!(await chrome.permissions.request({ origins: originsOf(x.site) }))) return say('Permission was not given.', true)
      else await send({ type: 'sync-now' })
      render()
    }
    li.append(name, b)

    return li
  }))
  const st = s.status
  $('status').textContent = st ? `${st.state}: ${st.detail} (${new Date(st.at).toLocaleTimeString()})` : 'No sync yet.'
  $('status').className = st && st.state !== 'ok' ? 'bad' : 'ok'
}

$('saveHub').onclick = async () => {
  const url = normalizeHubUrl($('hub').value, testMode)
  if (url && !testMode && !(await chrome.permissions.request({ origins: [`${url}/*`] }))) return say('Permission for the hub address was not given.', true)
  const r = await send({ type: 'save-hub', hubUrl: $('hub').value })
  if (r.error) return say(r.error, true)
  $('hub').value = r.hubUrl
  say('Saved.')
  render()
}
$('pair').onclick = async () => {
  const r = await send({ type: 'pair', code: $('code').value, name: $('devName').value })
  if (r.error) return say(r.error, true)
  $('code').value = ''
  say('Paired.')
  render()
}
$('askKey').onclick = async () => {
  const r = await send({ type: 'request-key', name: $('devName').value })
  if (r.error) return say(r.error, true)
  say('Asked. Approve this machine on a device that has the key.')
  render()
}
const showRequests = list => {
  $('requests').replaceChildren(...list.map(q => {
    const li = document.createElement('li')
    const name = document.createElement('span')
    name.textContent = `New device: ${q.name} wants the key`
    const act = (id, label, type) => Object.assign(document.createElement('button'), { id: `${id}-${q.id}`, textContent: label, onclick: async () => {
      const r = await send({ type, id: q.id })
      say(r.error ?? (type === 'approve-key' ? 'Approved.' : 'Rejected.'), Boolean(r.error))
      poll()
    } })
    li.append(name, act('approve', 'Approve', 'approve-key'), act('reject', 'Reject', 'reject-key'))

    return li
  }))
}
// While open: a waiting machine checks for its key, a machine with the key lists the requests.
async function poll() {
  const s = await send({ type: 'get-state' })
  if (s.error) return
  if (s.keyWait) {
    const r = await send({ type: 'check-key' })
    if (r.error) say(r.error, true)
    if (r.error || r.done) render()
  } else if (s.canApprove) showRequests((await send({ type: 'key-requests' })).requests ?? [])
}
setInterval(poll, 3000)
$('newKey').onclick = async () => {
  const r = await send({ type: 'set-key' })
  if (r.error) return say(r.error, true)
  $('keyShown').replaceChildren('Save this key now, it is not shown again: ', Object.assign(document.createElement('code'), { textContent: r.key }))
  render()
}
$('saveKey').onclick = async () => {
  const r = await send({ type: 'set-key', key: $('key').value })
  if (r.error) return say(r.error, true)
  $('key').value = ''
  say('Key saved.')
  render()
}
const addSite = async site => {
  if (!site) return say('That is not a site name. Use something like github.com.', true)
  if (!(await chrome.permissions.request({ origins: originsOf(site) }))) return say('Permission was not given.', true)
  await send({ type: 'add-site', site })
  if (site !== ALL_SITES) $('site').value = ''
  say(`Added ${site}.`)
  render()
}
$('addSite').onclick = () => addSite(normalizeSite($('site').value))
$('allSites').onclick = () => addSite(ALL_SITES)
$('sync').onclick = async () => { say('Syncing...'); await send({ type: 'sync-now' }); say('Done.'); render() }
$('reset').onclick = async () => {
  if (!confirm('Replace the copy on the hub with what this machine has?')) return
  const r = await send({ type: 'reset' })
  if (r.error) return say(r.error, true)
  render()
}
poll()
$('version').textContent = `Chrome Session Sync ${chrome.runtime.getManifest().version}`
render()
