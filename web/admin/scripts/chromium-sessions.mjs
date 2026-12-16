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
      const observedAt = new Date(Date.now() - 10_000).toISOString()
      const session = { ID: 'session-1', UserID: 'user-1', UserEmail: 'one@example.com', UserStatus: 'active', IssuedAt: new Date().toISOString(), ExpiresAt: new Date(Date.now() + 3600_000).toISOString(), Peers: [
        { ID: 'peer-a', PublicKey: 'key-a', AssignedIP: '10.42.0.2/32', GatewayID: 'gateway-1', GatewayName: 'Gateway One', Telemetry: { RXBytes: 0, TXBytes: 1234567, LastHandshakeAt: null, ObservedAt: observedAt } },
        { ID: 'peer-b', PublicKey: 'key-b', AssignedIP: '10.43.0.2/32', GatewayID: 'gateway-2', GatewayName: 'Gateway Two', Telemetry: { RXBytes: 9876543210, TXBytes: 42, LastHandshakeAt: '2026-12-01T12:30:00Z', ObservedAt: observedAt } },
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
  const detailsButton = await page.$('button[aria-label^="View details"]')
  await detailsButton.click()
  await page.waitForFunction(() => document.body.innerText.includes('0 B') && document.body.innerText.includes('1,234,567 B') && document.body.innerText.includes('Never observed') && document.body.innerText.includes('Cumulative gateway counters, not rates.') && document.body.innerText.includes('9,876,543,210 B')).catch(async () => { throw new Error((await page.$eval('body', node => node.innerText)).slice(-1300)) })
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, 'mobile detail drawer does not overflow horizontally')
  await page.$eval('button[aria-label="Close drawer"]', (button) => button.click())
  assert.ok(requests.some((request) => request.path === '/admin/sessions/page' && request.query.includes('gateway_id=gateway-2')), 'selected gateway sent to paged request')
  await page.$('button[aria-label^="View details"]')?.then((button) => button.click())
  await page.waitForFunction(() => document.body.innerText.includes('9,876,543,210 B'))
  await page.$eval('button[aria-label="Close drawer"]', (button) => button.click())
  gatewayFails = true
  await page.evaluate(() => [...document.querySelectorAll('button')].find((button) => button.textContent.includes('Refresh'))?.click())
  await page.waitForFunction(() => document.body.innerText.includes('Sessions') && !document.body.innerText.includes('9,876,543,210 B'))
  assert.equal(await page.evaluate(() => document.body.innerText.includes('9,876,543,210 B')), false, 'refresh does not retain the old peer telemetry sample')
  await page.waitForFunction(() => document.body.innerText.includes('Gateway options unavailable'))
  assert.equal(await page.evaluate(() => document.body.innerText.includes('Session details')), false, 'refresh closes stale telemetry drawer')
  assert.ok(requests.filter((request) => request.path === '/admin/sessions/page').length >= 3, 'session refresh still executes when the gateway list is unavailable')
  assert.ok((await page.$eval('body', (node) => node.innerText)).includes('Sessions'), 'session list remains usable after gateway-list failure')
  assert.deepEqual(errors, [])
  console.log('Chromium Sessions telemetry, refresh, and mobile checks passed')
} finally {
  await browser.close()
}
