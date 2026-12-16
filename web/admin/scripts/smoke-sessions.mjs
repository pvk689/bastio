import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

const src = new URL('../src/', import.meta.url)
const page = await readFile(new URL('pages/Sessions.jsx', src), 'utf8')
const api = await readFile(new URL('api.js', src), 'utf8')
const html = await readFile(new URL('../../../internal/api/adminui/dist/index.html', import.meta.url), 'utf8')
const jsPath = html.match(/src="([^"]+\.js)"/)?.[1]
assert.ok(jsPath, 'built bundle is referenced')
const bundle = await readFile(new URL(`../../../internal/api/adminui/dist/${jsPath.replace(/^\//, '')}`, import.meta.url), 'utf8')
for (const source of [page, bundle]) {
  assert.match(source, /Load older sessions|Load older/)
  assert.match(source, /Search sessions/)
  assert.match(source, /Active|All states/)
}
assert.match(api, /normalizeSessionPage/)
assert.match(api, /lastHandshakeAt/)
assert.match(page, /admin\/sessions\/page/)
assert.match(page, /before_id/)
assert.match(page, /gateway_id/)
assert.match(page, /loadGatewayChoices/)
assert.match(page, /normalizeGateway/)
assert.match(page, /Gateway options unavailable/)
assert.match(page, /reset: true, preserve: true/)
assert.match(page, /stateFilter/)
assert.match(page, /sequence\.current/)
assert.match(page, /Details/)
assert.match(page, /Revoke/)
console.log('sessions smoke checks passed')
