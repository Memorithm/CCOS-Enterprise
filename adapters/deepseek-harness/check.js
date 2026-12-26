#!/usr/bin/env node
// Read a reviewed argv vector on stdin. Never echo server output or credentials.
import { readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { apply } from '@memorithm/ccos-deepseek-harness'
import { GOVERNED_READ_TOOLS } from './tools.js'
import { StdioMcpClient } from './mcp-stdio.js'

async function checkStdio(command, args) {
  const client = new StdioMcpClient({ command, args, requestTimeoutMs: 5000, logger: {} })
  let server
  try {
    await client.start()
    server = client.child
    const catalogue = await client.request('tools/list', {})
    if (!Array.isArray(catalogue?.tools) || catalogue.isError ||
        !catalogue.tools.some(tool => tool?.name === 'memory.recall')) {
      throw new Error('Missing recall catalogue')
    }
  } finally {
    await client.close()
  }
  if (server.exitCode !== 0) throw new Error('Unclean shutdown')
}

// Validate the installed plugin and its complete allowlist without executing
// any tools. Never drain an operator's pending captures during a diagnostic.
async function checkPlugin(command, args) {
  const stateDir = await mkdtemp(join(tmpdir(), 'ccos-dsh-check-'))
  const tools = new Set()
  const hooks = new Set()
  const register = (set, name) => {
    if (set.has(name)) throw new Error('Duplicate registration')
    set.add(name)
    return () => set.delete(name)
  }
  try {
    const dispose = await apply({
      tools: { register: tool => register(tools, tool.name) },
      on: event => register(hooks, event),
      logger: { warn() {} },
    }, {
      command, args, stateDir, failOnStartupError: true,
      captureEnabled: false, recallEnabled: false, toolTimeoutMs: 5000,
    })
    try {
      if (tools.size !== GOVERNED_READ_TOOLS.length ||
          !GOVERNED_READ_TOOLS.every(({ dsh }) => tools.has(dsh)) ||
          !['agent/pre-step', 'session/event', 'session/disposed'].every(event => hooks.has(event))) {
        throw new Error('Missing plugin registrations')
      }
    } finally {
      await dispose()
    }
    if (tools.size || hooks.size) throw new Error('Plugin cleanup failed')
  } finally {
    await rm(stateDir, { recursive: true, force: true })
  }
}

const mode = process.argv[2]
try {
  const argv = JSON.parse(readFileSync(0, 'utf8'))
  if (process.argv.length !== 3 || !['--stdio', '--plugin'].includes(mode) ||
      !Array.isArray(argv) || !argv.length || argv.length > 256 ||
      !argv.every(s => typeof s === 'string' && s && !s.includes('\0'))) {
    throw new Error('Invalid check arguments')
  }
  const check = mode === '--plugin' ? checkPlugin : checkStdio
  await check(argv[0], argv.slice(1))
  console.log(`DeepSeek ${mode.slice(2)} check passed`)
} catch {
  console.error('DeepSeek check failed')
  process.exitCode = 1
}
