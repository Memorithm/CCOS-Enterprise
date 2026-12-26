#!/usr/bin/env node
// Read a reviewed argv vector on stdin. Never echo server output or credentials.
import { readFileSync } from 'node:fs'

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

try {
  const argv = JSON.parse(readFileSync(0, 'utf8'))
  if (process.argv.length !== 3 || process.argv[2] !== '--stdio' ||
      !Array.isArray(argv) || !argv.length || argv.length > 256 ||
      !argv.every(s => typeof s === 'string' && s && !s.includes('\0'))) {
    throw new Error('Invalid check arguments')
  }
  await checkStdio(argv[0], argv.slice(1))
  console.log('DeepSeek stdio check passed')
} catch {
  console.error('DeepSeek stdio check failed')
  process.exitCode = 1
}
