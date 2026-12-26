// Run the compiled extension with a minimal VS Code host and no shell commands.
const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { createRequire } = require('node:module')
const { resolve } = require('node:path')
const test = require('node:test')
const { compileFunction } = require('node:vm')

test('the contributed focus command renders a failure through the installed entry', async () => {
  const root = resolve(__dirname, '../core/editors/vscode')
  const manifest = require(resolve(root, 'package.json'))
  const entry = resolve(root, manifest.main)
  const load = createRequire(entry)
  const commands = new Map()
  const panel = {
    webview: { cspSource: 'vscode-resource:', onDidReceiveMessage() {} },
    onDidDispose() {},
    reveal() {},
  }
  const host = {
    commands: { registerCommand(id, handler) { commands.set(id, handler) } },
    workspace: {
      workspaceFolders: [{ uri: { fsPath: root } }],
      getConfiguration: () => ({ get: (_, fallback) => fallback }),
    },
    ProgressLocation: { Window: 1 },
    ViewColumn: { Beside: 2 },
    window: {
      withProgress: (_, task) => task(),
      createWebviewPanel: () => panel,
    },
  }
  let trace
  const dependencies = {
    vscode: host,
    fs: { writeFileSync(path, text) { trace = { path, text } } },
    child_process: {
      exec(command, options, done) {
        assert.equal(command, 'cargo test')
        assert.equal(options.cwd, root)
        done(new Error('exit 1'), '', 'assertion failed')
      },
      execFile(binary, args, options, done) {
        assert.equal(binary, 'ccos')
        assert.equal(args[0], 'focus')
        assert.equal(args[args.indexOf('--input') + 1], trace.path)
        assert.match(trace.text, /assertion failed/)
        assert.ok(args.includes('--json'))
        done(null, JSON.stringify({
          message: 'check <failed>', workspace_files: 3, entries: [
            { file: 'src/lib.rs', role: 'cause', content: 'a < b' },
          ],
        }))
      },
    },
  }
  const extension = {}
  const run = compileFunction(readFileSync(entry, 'utf8'), ['exports', 'require'], { filename: entry })
  run(extension, id => dependencies[id] ?? load(id))
  extension.activate({ subscriptions: [] })
  const command = manifest.contributes.commands.find(c => c.command === 'ccos.focus')
  await commands.get(command.command)()
  assert.match(panel.webview.html, /check &lt;failed&gt;/)
  assert.match(panel.webview.html, /data-file="src\/lib.rs"/)
  assert.match(panel.webview.html, /a &lt; b/)
  extension.deactivate()
})
