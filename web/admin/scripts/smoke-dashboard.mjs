import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'

const root = new URL('../src/', import.meta.url)
const app = await readFile(new URL('App.jsx', root), 'utf8')
const page = await readFile(new URL('pages/Dashboard.jsx', root), 'utf8')
const gateways = await readFile(new URL('pages/Gateways.jsx', root), 'utf8')
const sessions = await readFile(new URL('pages/Sessions.jsx', root), 'utf8')
const api = await readFile(new URL('../../../internal/api/adminui/dist/index.html', import.meta.url), 'utf8')
const bundlePath = api.match(/src="([^"]+\.js)"/)?.[1]
assert.ok(bundlePath, 'built dashboard bundle exists')
const bundle = await readFile(new URL(`../../../internal/api/adminui/dist/${bundlePath.replace(/^\//, '')}`, import.meta.url), 'utf8')
assert.match(app, /key: 'dashboard'/)
assert.match(app, /window\.location\.hash = '#\/dashboard'/)
assert.match(page, /\/admin\/dashboard/)
assert.match(page, /document\.visibilityState === 'visible'/)
assert.match(page, /busy\.current/)
assert.match(page, /Refreshing…/)
assert.match(gateways, /healthStatus/)
assert.match(sessions, /admin\/sessions\/page/)
assert.match(sessions, /Load older sessions/)
assert.match(bundle, /Healthy gateways/)
assert.match(bundle, /Snapshot/)
console.log('dashboard smoke checks passed')
