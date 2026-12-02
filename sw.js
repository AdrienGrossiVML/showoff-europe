// Déchiffre à la volée les fichiers de la présentation publiée (chaque fichier X est en ligne sous X.enc, chiffré
// AES-GCM : 12 octets d'IV puis le chiffré). La clé vient de la page d'entrée (index.html), gardée dans IndexedDB.
// Sans clé valide, toute demande renvoie vers la page du mot de passe.
const LIBRES = new Set(['', 'index.html', 'sw.js', 'crypt.json', 'verif.enc'])
const TYPES = {
  html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', json: 'application/json',
  svg: 'image/svg+xml', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', mp4: 'video/mp4', webm: 'video/webm',
  glb: 'model/gltf-binary', hdr: 'application/octet-stream', woff: 'font/woff', woff2: 'font/woff2', ttf: 'font/ttf', otf: 'font/otf', ico: 'image/x-icon', wasm: 'application/wasm',
}

self.addEventListener('install', () => self.skipWaiting())
self.addEventListener('activate', (ev) => ev.waitUntil(self.clients.claim()))

let cleMemo = null
const base = () => new Promise((ok, ko) => { const r = indexedDB.open('showoff', 1); r.onupgradeneeded = () => r.result.createObjectStore('cle'); r.onsuccess = () => ok(r.result); r.onerror = () => ko(r.error) })
async function cle() {
  if (cleMemo && cleMemo.expire > Date.now()) return cleMemo.cle
  const db = await base()
  const v = await new Promise((ok) => { const r = db.transaction('cle').objectStore('cle').get('k'); r.onsuccess = () => ok(r.result); r.onerror = () => ok(null) })
  if (!v || v.expire <= Date.now()) return null
  cleMemo = { cle: await crypto.subtle.importKey('raw', v.brut, { name: 'AES-GCM' }, false, ['decrypt']), expire: v.expire }
  return cleMemo.cle
}

// Fichiers déjà déchiffrés (les vidéos sont demandées par morceaux : on ne déchiffre qu'une fois).
const dechiffres = new Map()
async function contenu(k, relatif) {
  if (!dechiffres.has(relatif)) {
    dechiffres.set(relatif, (async () => {
      const r = await fetch(`${self.registration.scope}${relatif}.enc`)
      if (!r.ok) throw new Error(r.status === 404 ? '404' : String(r.status))
      const buf = await r.arrayBuffer()
      return crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, k, buf.slice(12))
    })())
  }
  return dechiffres.get(relatif)
}

async function servir(requete, relatif) {
  const k = await cle()
  const portee = self.registration.scope
  if (!k) return requete.mode === 'navigate' ? Response.redirect(`${portee}index.html`, 302) : new Response('', { status: 401 })
  let clair
  try { clair = await contenu(k, relatif) } catch (e) {
    dechiffres.delete(relatif)
    if (e.message === '404') return new Response('', { status: 404 })
    // La clé ne déchiffre plus (mot de passe changé) : on l'oublie et on revient à la page du mot de passe.
    cleMemo = null
    const db = await base()
    db.transaction('cle', 'readwrite').objectStore('cle').delete('k')
    return requete.mode === 'navigate' ? Response.redirect(`${portee}index.html`, 302) : new Response('', { status: 401 })
  }
  const ext = relatif.split('.').pop().toLowerCase()
  const type = TYPES[ext] ?? 'application/octet-stream'
  if (ext !== 'mp4' && ext !== 'webm') dechiffres.delete(relatif) // seuls les médias restent en mémoire
  // Demande par morceaux (vidéo) : répondre 206 avec le morceau, sinon le navigateur refuse la vidéo pour la 3D.
  const plage = /bytes=(\d*)-(\d*)/.exec(requete.headers.get('range') ?? '')
  if (plage) {
    const total = clair.byteLength
    const debut = plage[1] ? Number(plage[1]) : Math.max(0, total - Number(plage[2]))
    const fin = plage[1] && plage[2] ? Math.min(Number(plage[2]), total - 1) : total - 1
    return new Response(clair.slice(debut, fin + 1), { status: 206, headers: {
      'content-type': type, 'content-range': `bytes ${debut}-${fin}/${total}`, 'content-length': String(fin - debut + 1), 'accept-ranges': 'bytes' } })
  }
  return new Response(clair, { status: 200, headers: { 'content-type': type, 'accept-ranges': 'bytes', 'cache-control': 'no-store' } })
}

self.addEventListener('fetch', (ev) => {
  const url = new URL(ev.request.url)
  const portee = new URL(self.registration.scope)
  if (ev.request.method !== 'GET' || url.origin !== portee.origin || !url.pathname.startsWith(portee.pathname)) return
  const relatif = decodeURIComponent(url.pathname.slice(portee.pathname.length))
  if (LIBRES.has(relatif) || relatif.endsWith('.enc')) return
  ev.respondWith(servir(ev.request, relatif))
})
