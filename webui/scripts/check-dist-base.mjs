// Copyright (c) 2026 Nrupal Akolkar
// SPDX-License-Identifier: Apache-2.0

// Dist base-path guard: fails the build when dist/index.html points
// its module script or stylesheet at a base other than the one the
// build was made for.
//
// Why this exists (2026-12-02 incident): the same source ships two
// builds — GitHub Pages under /guardian-mesh/ and guardian.aimlds.org
// at its domain root. A root-served origin handed a /guardian-mesh/
// dist answers the asset URLs with the SPA fallback (index.html),
// the module script receives HTML instead of JavaScript, React never
// mounts, and the site renders completely blank while every file
// check passes. This guard makes that mismatch a build failure, not
// a production discovery.
//
// Usage: node scripts/check-dist-base.mjs [--base /] [--dist dist]
//   --base  the base the dist was built for ("/" or "/guardian-mesh/")
//   --dist  the dist directory to inspect (default "dist")

import { readFileSync } from 'fs'
import { join } from 'path'

const args = process.argv.slice(2)
function argValue(flag, fallback) {
  const i = args.indexOf(flag)
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback
}

const rawBase = argValue('--base', process.env.VITE_BASE_PATH || '/')
const base = rawBase.endsWith('/') ? rawBase : `${rawBase}/`
const distDir = argValue('--dist', 'dist')

const indexPath = join(distDir, 'index.html')
let html
try {
  html = readFileSync(indexPath, 'utf-8')
} catch {
  console.error(`check-dist-base: cannot read ${indexPath} — run the build first`)
  process.exit(1)
}

const refs = []
for (const m of html.matchAll(/(?:src|href)="([^"]+)"/g)) {
  if (m[1].startsWith('/')) refs.push(m[1])
}
const assetRefs = refs.filter((r) => r.includes('/assets/'))
if (assetRefs.length === 0) {
  console.error('check-dist-base: no /assets/ references found in dist/index.html — unexpected shell')
  process.exit(1)
}

const bad = assetRefs.filter((r) => !r.startsWith(`${base}assets/`))
if (bad.length > 0) {
  console.error(
    `check-dist-base: FAIL — dist was built for the wrong base.\n` +
      `  expected asset prefix: ${base}assets/\n` +
      `  found: ${bad.join(', ')}\n` +
      `A dist whose asset URLs do not match the serving base renders ` +
      `blank at the origin (SPA fallback answers the JS request with HTML). ` +
      `For guardian.aimlds.org use: npm run build:guardian`,
  )
  process.exit(1)
}

console.log(`check-dist-base: OK — ${assetRefs.length} asset ref(s) under ${base}assets/`)
