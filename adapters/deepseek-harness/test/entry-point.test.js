import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import { apply, name } from '@memorithm/ccos-deepseek-harness'

test('installed entry registers governed tools, calls stdio with session identity and unloads', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'ccos-entry-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const log = join(root, 'calls.jsonl')
  const stateDir = join(root, 'outbox')
  const tools = new Map()
  const hooks = new Map()
  assert.equal(name, 'ccos-enterprise-memory')
  const dispose = await apply({
    tools: {
      register(tool) {
        tools.set(tool.name, tool)
        return () => tools.delete(tool.name)
      },
    },
    on(event, handler) {
      hooks.set(event, handler)
      return () => hooks.delete(event)
    },
  }, {
    command: process.execPath,
    args: [fileURLToPath(new URL('./fake-mcp-server.mjs', import.meta.url))],
    env: { FAKE_MCP_LOG: log },
    tenantId: 'acme',
    actorId: 'alice',
    stateDir,
    failOnStartupError: true,
  })
  try {
    assert.deepEqual(await readdir(stateDir), [])
    const session = { id: 'editor-session' }
    hooks.get('session/event')(session, { type: 'turn/start', data: { turn: 4 } })
    const result = await tools.get('ccos_recall').execute(
      { query: 'lighthouse' }, { agent: { session }, callId: 'read-1' },
    )
    assert.equal(result.content[0].text, 'remembered fact')
    const call = JSON.parse(await readFile(log, 'utf8'))
    assert.equal(call.name, 'memory.recall')
    assert.deepEqual(call.arguments, { query: 'lighthouse' })
    const meta = call._meta.ccos
    assert.equal(meta.tenant_id, 'acme')
    assert.equal(meta.actor_id, 'alice')
    assert.equal(meta.dsh_session_id, session.id)
    assert.equal(meta.turn_id, '4')
    assert.equal(meta.tool_call_id, 'read-1')
  } finally {
    await dispose()
  }
  assert.equal(tools.size, 0)
  assert.equal(hooks.size, 0)
})

test('disabled plugin does not spawn a server, open an outbox or register tools', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'ccos-disabled-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const dispose = await apply({
    tools: { register: assert.fail },
    on: assert.fail,
  }, {
    enabled: false, command: join(root, 'missing'), stateDir: join(root, 'outbox'),
    failOnStartupError: true,
  })
  await dispose()
  assert.deepEqual(await readdir(root), [])
})

test('plugin diagnostic requires the full catalogue and never calls tools or drains user state', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'ccos-check-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const run = (mode, ...args) => spawnSync(process.execPath, [
    fileURLToPath(new URL('../check.js', import.meta.url)), mode,
  ], {
    input: JSON.stringify([process.execPath, ...args]),
    env: { ...process.env, DSH_HOME: root, TMPDIR: root, FAKE_MCP_LOG: join(root, 'calls') },
    timeout: 10_000, encoding: 'utf8',
  })
  const fixture = fileURLToPath(new URL('./fake-mcp-server.mjs', import.meta.url))
  const ok = run('--plugin', fixture)
  assert.equal(ok.status, 0, ok.stderr)
  assert.match(ok.stdout, /plugin check passed/)
  const server = result => `
    require('node:readline').createInterface({ input: process.stdin }).on('line', line => {
      const { id } = JSON.parse(line)
      if (id) console.log(JSON.stringify({ jsonrpc: '2.0', id, result: ${JSON.stringify(result)} }))
    })
  `
  const incomplete = server({ tools: [{ name: 'memory.recall' }] })
  assert.equal(run('--stdio', '-e', incomplete).status, 0)
  assert.equal(run('--plugin', '-e', incomplete).status, 1)
  // Invalid initialization must close the still-running child before returning.
  assert.equal(run('--plugin', '-e', server(null)).status, 1)
  assert.deepEqual(await readdir(root), [])
})
