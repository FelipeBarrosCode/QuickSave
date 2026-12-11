// SPDX-License-Identifier: GPL-3.0-only
const { spawnSync } = require('node:child_process')
const path = require('node:path')

const python = process.platform === 'win32' ? 'python' : 'python3'
const script = path.join(__dirname, '../../scripts/desktop_with_rclone.py')
const result = spawnSync(python, [script, ...process.argv.slice(2)], { stdio: 'inherit' })
if (result.error) console.error(result.error.message)
process.exitCode = result.status ?? 1
