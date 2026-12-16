import assert from 'node:assert/strict'
import puppeteer from '/tmp/opencode/pptr/node_modules/puppeteer-core/lib/cjs/puppeteer/puppeteer-core.js'

const browser = await puppeteer.launch({ executablePath: '/snap/bin/chromium', headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] })
try {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } })
  const errors = []
  const requests = []
  let gatewayFails = false
  page.on('pageerror', (error) => errors.push(String(error)))
  await page.setRequestInterception(true)
  page.on('request', (request) => {
    const url = new URL(request.url())
    if (url.pathname === '/admin/gateways') {
      requests.push({ path: url.pathname, query: url.search })
      return gatewayFails ? request.respond({ status: 503, contentType: 'application/json', body: '{"error":"unavailable"}' }) : request.respond({ status: 200, contentType: 'application/json', body: JSON.stringify([{ ID: 'gateway-2', Name: 'Gateway Two', Region: 'test' }]) })
    }
    if (url.pathname === '/admin/sessions/page') {
      requests.push({ path: url.pathname, query: url.search })
      const filtered = new URLSearchParams(url.search).get('gateway_id') === 'gateway-2'
      const session = { ID: 'session-1', UserID: 'user-1', UserEmail: 'one@example.com', UserStatus: 'active', IssuedAt: '2026-12-01T00:00:00Z', ExpiresAt: '2026-12-02T00:00:00Z', Peers: [
        { ID: 'peer-a', PublicKey: 'key-a', AssignedIP: '10.42.0.2/32', GatewayID: 'gateway-1', GatewayName: 'Gateway One' },
        { ID: 'peer-b', PublicKey: 'key-b', AssignedIP: '10.43.0.2/32', GatewayID: 'gateway-2', GatewayName: 'Gateway Two' },
      ] }
      return request.respond({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: filtered ? [session] : [], has_more: false, total: 1, filtered: filtered ? 1 : 0, counts: { active: 1, expired: 0, revoked: 0 }, filtered_counts: { active: filtered ? 1 : 0, expired: 0, revoked: 0 } }) })
    }
    if (url.pathname === '/admin/dashboard') return request.respond({ status: 200, contentType: 'application/json', body: '{}' })
    if (url.pathname.startsWith('/admin/')) return request.respond({ status: 200, contentType: 'application/json', body: '[]' })
    return request.continue()
  })
  await page.goto('http://127.0.0.1:4178/', { waitUntil: 'networkidle0' })
  await page.evaluate(() => { sessionStorage.setItem('bastio.admin.jwt', 'mock'); sessionStorage.setItem('bastio.admin.identity', JSON.stringify({ email: 'admin@example.com' })) })
  await page.reload({ waitUntil: 'networkidle0' })
  await page.evaluate(() => { window.location.hash = '#/sessions' })
  await page.waitForFunction(() => [...document.querySelectorAll('label')].some((label) => label.textContent.includes('Gateway'))).catch(async () => { throw new Error(`gateway select absent: ${(await page.$eval('body', (node) => node.innerText)).slice(0, 500)}; requests=${JSON.stringify(requests)}`) })
  assert.ok(requests.some((request) => request.path === '/admin/gateways'), `gateway list request missing ${JSON.stringify(requests)}`)
  const gatewayControl = await page.evaluate(() => [...document.querySelectorAll('label')].find((label) => label.textContent.includes('Gateway'))?.htmlFor)
  assert.ok(gatewayControl, 'gateway filter control exists')
  await page.evaluate((id) => document.getElementById(id)?.click(), gatewayControl)
  await page.waitForFunction(() => [...document.querySelectorAll('[role=option]')].some((item) => item.textContent.includes('Gateway Two')))
  await page.evaluate(() => [...document.querySelectorAll('[role=option]')].find((item) => item.textContent.includes('Gateway Two'))?.click())
  await page.waitForFunction(() => document.body.innerText.includes('Gateway One') && document.body.innerText.includes('Gateway Two'))
  assert.ok(requests.some((request) => request.path === '/admin/sessions/page' && request.query.includes('gateway_id=gateway-2')), 'selected gateway sent to paged request')
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'mobile page does not overflow horizontally')
  gatewayFails = true
  await page.reload({ waitUntil: 'networkidle0' })
  await page.waitForFunction(() => document.body.innerText.includes('Gateway options unavailable'))
  assert.ok(requests.some((request) => request.path === '/admin/sessions/page'), 'sessions continue loading after gateway-list failure')
  assert.deepEqual(errors, [])
  console.log('Chromium Sessions gateway and mobile checks passed')
} finally {
  await browser.close()
}
