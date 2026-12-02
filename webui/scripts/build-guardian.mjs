// Copyright (c) 2026 Nrupal Akolkar
// SPDX-License-Identifier: Apache-2.0

// The guardian.aimlds.org build: the same steps as "npm run build",
// but in Vite mode "guardian" (webui/.env.guardian: base "/" + the
// live daemon endpoint), followed by the dist base-path guard so a
// wrong-base dist can never leave this script green.
//
// The box origin serves the dist at its domain root; the default
// build targets GitHub Pages under /guardian-mesh/. Shipping the
// default dist to the box renders the site blank (2026-12-02
// incident). This script is the only supported route to a box dist.

import { spawnSync } from 'child_process'
import { copyFileSync } from 'fs'
import { dirname, join } from 'path'
import { fileURLToPath } from 'url'

const webuiDir = join(dirname(fileURLToPath(import.meta.url)), '..')

function run(command, args) {
  const p = spawnSync(command, args, { cwd: webuiDir, stdio: 'inherit' })
  if (p.status !== 0) {
    console.error(`build-guardian: step failed (${command} ${args.join(' ')})`)
    process.exit(p.status ?? 1)
  }
}

run(process.execPath, ['scripts/check-releases.mjs'])
run(process.execPath, ['node_modules/typescript/bin/tsc', '-b'])
run(process.execPath, ['node_modules/vite/bin/vite.js', 'build', '--mode', 'guardian'])
copyFileSync(join(webuiDir, 'dist', 'index.html'), join(webuiDir, 'dist', '404.html'))
run(process.execPath, ['scripts/check-dist-base.mjs', '--base', '/', '--dist', 'dist'])
console.log('build-guardian: dist ready (base /, live endpoint, base guard passed)')
