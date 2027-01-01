// Copyright (c) 2026 Nrupal Akolkar
// SPDX-License-Identifier: Apache-2.0
//
// Panel click-through harness (G-07).
//
// Drives a real headless Chrome against a served WebUI build and
// walks the panel journey the way a person does. The WebUI ships in
// two shapes (webui/src/App.tsx), and the harness covers both —
// run it once per shape with GM_MODE set:
//
//   GM_MODE=live   the production shape: the build carries a daemon
//                  endpoint (VITE_GUARDIAN_MESH_ENDPOINT), so /panel
//                  renders the dashboard with NO login gate and
//                  /login redirects to /panel. Legs: the panel
//                  renders its real content, the assets arrive with
//                  correct content types, the public pages render.
//
//   GM_MODE=login  the login-walled shape: no endpoint in the build,
//                  so /panel sits behind the login. Legs: an
//                  unauthenticated visit redirects to the login
//                  page, a wrong password is rejected, the public
//                  pages render, and the real login passes the
//                  first factor and reaches the authenticator gate
//                  (TOTP step or the 2FA-setup page). The journey
//                  stops at that gate on purpose: completing it
//                  needs the account holder's authenticator.
//
// Seeding browser storage to fake a session is NOT proof and is not
// done here. If no credential is supplied in login mode, the login
// leg reports BLOCKED and the harness exits 2 — the missing
// credential is named, never papered over.
//
// Required environment:
//   GM_WEBUI_URL        base URL of the served WebUI (e.g. http://127.0.0.1:8080)
//   GM_CHROME_PATH      path to a Chrome/Chromium executable
//   GM_PUPPETEER_DIR    directory whose node_modules holds puppeteer-core
//   GM_MODE             "live" or "login"
// Optional:
//   GM_PANEL_USER       panel username (default: admin)
//   GM_PANEL_PASSWORD   the real panel password, from a house record.
//                       Absent in login mode = login leg BLOCKED.
//
// Provisioning (dev box): Chrome for Testing via
//   npx -y @puppeteer/browsers install chrome@stable --path <dir>
// and puppeteer-core via `npm i puppeteer-core` in a scratch dir.
//
// Exit codes: 0 = every leg PASS; 1 = any leg FAIL; 2 = login leg
// BLOCKED (no credential supplied), all other legs PASS.

import { createRequire } from 'module'
import { join } from 'path'

const base = process.env.GM_WEBUI_URL
const chromePath = process.env.GM_CHROME_PATH
const puppeteerDir = process.env.GM_PUPPETEER_DIR
const mode = process.env.GM_MODE || ''
const user = process.env.GM_PANEL_USER || 'admin'
const password = process.env.GM_PANEL_PASSWORD || ''

if (!base || !chromePath || !puppeteerDir || (mode !== 'live' && mode !== 'login')) {
  console.error('BLOCKED harness: GM_WEBUI_URL, GM_CHROME_PATH, GM_PUPPETEER_DIR and GM_MODE=live|login are required')
  process.exit(2)
}

const require = createRequire(join(puppeteerDir, 'package.json'))
const puppeteer = require('puppeteer-core')

const results = []
function leg(name, status, detail) {
  results.push({ name, status })
  console.log(`LEG ${name}: ${status} — ${detail}`)
}

const jsResponses = []
let browser
try {
  browser = await puppeteer.launch({
    executablePath: chromePath,
    headless: true,
    args: ['--no-sandbox', '--disable-gpu'],
  })
  const page = await browser.newPage()
  page.on('response', (res) => {
    const url = res.url()
    if (new URL(url).pathname.endsWith('.js')) {
      jsResponses.push({ url, type: res.headers()['content-type'] || '' })
    }
  })

  if (mode === 'live') {
    // The panel renders with no login gate in this shape.
    await page.goto(`${base}/panel`, { waitUntil: 'networkidle0', timeout: 30000 })
    const text = await page.evaluate(() => document.body.innerText)
    const hasPasswordField = (await page.$('#password')) !== null
    // The live dashboard's own words (DashboardPage live branch):
    // "Live panel. Connected to the Guardian Mesh daemon..." plus the
    // firewall status card. ("Demonstration panel." is the non-live
    // variant's banner — the two shapes carry different text.)
    const renders = text.includes('Live panel.') && /protocol firewall/i.test(text)
    leg('panel-live-mode', renders && !hasPasswordField ? 'PASS' : 'FAIL',
      `GET /panel rendered the dashboard (markers: ${renders}); password field present: ${hasPasswordField} (live mode has no login gate by design — App.tsx LIVE_MODE branch)`)
  } else {
    // Unauthenticated /panel redirects to the login page.
    await page.goto(`${base}/panel`, { waitUntil: 'networkidle0', timeout: 30000 })
    const afterPanel = page.url()
    const hasPasswordField = (await page.$('#password')) !== null
    leg('unauthenticated-redirect',
      afterPanel.includes('/login') && hasPasswordField ? 'PASS' : 'FAIL',
      `GET /panel landed on ${afterPanel}; password field present: ${hasPasswordField}`)

    // Wrong password rejected.
    await page.goto(`${base}/login`, { waitUntil: 'networkidle0', timeout: 30000 })
    await page.type('#username', user)
    await page.type('#password', 'definitely-wrong-harness-password')
    await page.click('button[type="submit"]')
    await new Promise((r) => setTimeout(r, 2000))
    const afterWrong = page.url()
    const stillLogin = afterWrong.includes('/login') && (await page.$('#password')) !== null
    leg('wrong-password-rejected', stillLogin ? 'PASS' : 'FAIL',
      `after wrong password the browser is on ${afterWrong}`)
  }

  // JS assets served with a JavaScript content type (the v0.34.1
  // blank-panel falsification).
  const badAssets = jsResponses.filter((r) => !r.type.includes('javascript'))
  leg('asset-content-types',
    jsResponses.length > 0 && badAssets.length === 0 ? 'PASS' : 'FAIL',
    `${jsResponses.length} JS asset response(s), ${badAssets.length} with a non-JavaScript content type` +
      (badAssets.length ? ` (first: ${badAssets[0].url} -> ${badAssets[0].type})` : ''))

  // Public pages render their real markers.
  const publicPages = [
    ['/agents', 'For agents'],
    ['/architecture', 'Architecture, measured'],
    ['/guide', 'User guide & help'],
    ['/releases', 'Releases'],
    ['/privacy', 'Privacy'],
    ['/terms', 'Terms of use'],
  ]
  let publicOk = 0
  const publicDetail = []
  for (const [route, marker] of publicPages) {
    await page.goto(`${base}${route}`, { waitUntil: 'networkidle0', timeout: 30000 })
    const text = await page.evaluate(() => document.body.innerText)
    const ok = text.includes(marker)
    if (ok) publicOk += 1
    publicDetail.push(`${route}:${ok ? 'ok' : 'MISSING'}`)
  }
  leg('public-pages', publicOk === publicPages.length ? 'PASS' : 'FAIL',
    publicDetail.join(' '))

  // The real login, up to the authenticator gate (login mode only).
  if (mode === 'login') {
    if (!password) {
      leg('real-login', 'BLOCKED',
        'GM_PANEL_PASSWORD not supplied: the panel credential is not present in any house record (searched local records, repo docs, deploy records 2026-12-27); the Director must supply it or authorise resetting the compiled-in credential')
    } else {
      await page.goto(`${base}/login`, { waitUntil: 'networkidle0', timeout: 30000 })
      await page.type('#username', user)
      await page.type('#password', password)
      await page.click('button[type="submit"]')
      await new Promise((r) => setTimeout(r, 2500))
      const text = await page.evaluate(() => document.body.innerText)
      const atGate = text.includes('Authenticator Code') || text.includes('Set Up Two-Factor Auth')
      const atPanel = page.url().includes('/panel')
      leg('real-login', atGate || atPanel ? 'PASS' : 'FAIL',
        atGate
          ? 'first factor accepted; the authenticator gate was reached (journey boundary)'
          : atPanel
            ? 'login completed and the panel rendered'
            : `login did not reach a gate or the panel; browser is on ${page.url()}`)
    }
  }
} catch (err) {
  leg('harness', 'FAIL', `harness error: ${err.message}`)
} finally {
  if (browser) await browser.close()
}

const anyFail = results.some((r) => r.status === 'FAIL')
const anyBlocked = results.some((r) => r.status === 'BLOCKED')
console.log(`PANEL HARNESS (${mode}): ${results.filter((r) => r.status === 'PASS').length} PASS, ` +
  `${results.filter((r) => r.status === 'FAIL').length} FAIL, ` +
  `${results.filter((r) => r.status === 'BLOCKED').length} BLOCKED`)
process.exit(anyFail ? 1 : anyBlocked ? 2 : 0)
