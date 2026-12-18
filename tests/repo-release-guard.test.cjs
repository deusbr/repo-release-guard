'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn, execFileSync } = require('node:child_process');

const pkg = require('../package.json');
const { auditRepoHygiene, parseWorktreesPorcelain, planReleaseTag } = require('../index.cjs');

test('auditRepoHygiene detects missing files and flags leaked secret patterns with redacted previews', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-guard-test-'));
  const fakePat = 'ghp_' + '1234567890abcdefghij';
  try {
    fs.writeFileSync(path.join(dir, 'README.md'), '# Demo');
    fs.writeFileSync(path.join(dir, '.env.example'), 'TOKEN=' + fakePat);

    const res = auditRepoHygiene(dir);
    assert.equal(res.ready, false);
    assert.ok(res.missing.includes('license'));
    assert.ok(res.missing.includes('ciWorkflows'));
    assert.equal(res.secretFindings.length, 1);
    assert.equal(res.secretFindings[0].file, '.env.example');
    assert.equal(res.secretFindings[0].rule, 'github-pat');
    assert.equal(res.secretFindings[0].line, 1);
    assert.ok(res.secretFindings[0].preview.includes('***'));
    assert.equal(JSON.stringify(res).includes(fakePat), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('auditRepoHygiene detects committed .env files and expanded provider/credential patterns', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-guard-secrets-'));
  const rawTokens = [
    'gho_' + '1234567890abcdefghij',
    'sk-ant-' + 'abcdefghijklmnopqrstuvwx',
    'sk-or-v1-' + '1234567890abcdefghijkl',
    'sk_live_' + '1234567890abcdef',
    'gsk_' + '1234567890abcdefghijkl',
    'xai-' + '1234567890abcdefghijkl',
    'AIza' + 'SyDummyKeyValue12345678901234567890',
    'hf_' + 'AbCdEfGhIjKlMnOpQrStUv',
    'npm_' + 'AbCdEfGhIjKlMnOpQrStUv',
    'xoxb-' + '1234567890-abcdef',
    'https://discord.com/api/webhooks/123456789012345678/' + 'AbCdEfGhIjKlMnOpQrStUvWxYz',
    'Authorization: Bearer ' + 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
    'postgres://appuser:' + 'Sup3rS3cretP@ss' + '@db.example.com:5432/appdb'
  ];
  try {
    fs.writeFileSync(path.join(dir, 'README.md'), '# Demo');
    fs.writeFileSync(path.join(dir, 'LICENSE'), 'MIT');
    fs.writeFileSync(path.join(dir, '.gitignore'), 'node_modules/\n');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0' }));
    fs.mkdirSync(path.join(dir, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(path.join(dir, '.github', 'workflows', 'ci.yml'), 'name: CI\n');

    fs.writeFileSync(path.join(dir, '.env'), 'PORT=3000\n');
    fs.writeFileSync(path.join(dir, 'leaks.txt'), rawTokens.join('\n'));

    const res = auditRepoHygiene(dir);
    assert.equal(res.ready, false);
    const rules = res.secretFindings.map((f) => f.rule);
    assert.deepEqual(rules, [
      'committed-env-file',
      'github-token',
      'anthropic-key',
      'openrouter-key',
      'stripe-key',
      'groq-key',
      'xai-key',
      'google-api-key',
      'huggingface-token',
      'npm-token',
      'slack-token',
      'discord-webhook',
      'bearer-token',
      'database-url-credentials'
    ]);
    const serialized = JSON.stringify(res);
    for (const tok of rawTokens) {
      const secretPart = tok.includes('Bearer ') ? tok.split('Bearer ')[1] : tok.includes('Sup3rS3cretP@ss') ? 'Sup3rS3cretP@ss' : tok;
      assert.equal(serialized.includes(secretPart), false, `Secret leaked in serialized output: ${secretPart}`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('auditRepoHygiene rejects invalid package.json, supports pyproject.toml, and skips real virtualenvs', () => {
  const brokenDir = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-guard-badpkg-'));
  const pyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-guard-py-'));
  try {
    fs.writeFileSync(path.join(brokenDir, 'README.md'), '# Broken');
    fs.writeFileSync(path.join(brokenDir, 'LICENSE'), 'MIT');
    fs.writeFileSync(path.join(brokenDir, '.gitignore'), 'node_modules/\n');
    fs.writeFileSync(path.join(brokenDir, 'package.json'), '{ invalid json');
    fs.mkdirSync(path.join(brokenDir, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(path.join(brokenDir, '.github', 'workflows', 'ci.yml'), 'name: CI\n');

    const brokenRes = auditRepoHygiene(brokenDir);
    assert.equal(brokenRes.checks.manifest, false);
    assert.equal(brokenRes.packageMeta.invalidJson, true);
    assert.equal(brokenRes.ready, false);

    fs.writeFileSync(path.join(pyDir, 'README.md'), '# PyDemo');
    fs.writeFileSync(path.join(pyDir, 'LICENSE'), 'MIT');
    fs.writeFileSync(path.join(pyDir, '.gitignore'), '.venv/\n');
    fs.writeFileSync(
      path.join(pyDir, 'pyproject.toml'),
      '[project]\nname = "py-demo"\nversion = "0.4.2"\nlicense = { text = "MIT" }\n'
    );
    fs.mkdirSync(path.join(pyDir, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(path.join(pyDir, '.github', 'workflows', 'ci.yml'), 'name: CI\n');
    fs.mkdirSync(path.join(pyDir, '.venv'), { recursive: true });
    fs.writeFileSync(path.join(pyDir, '.venv', 'pyvenv.cfg'), 'home = /usr/bin\n');
    fs.writeFileSync(path.join(pyDir, '.venv', 'secret.txt'), 'ghp_' + '1234567890abcdefghij');
    fs.writeFileSync(path.join(pyDir, 'blob.dat'), Buffer.from([0, 1, 2, 3]));

    const pyRes = auditRepoHygiene(pyDir);
    assert.equal(pyRes.ready, true);
    assert.equal(pyRes.checks.manifest, true);
    assert.deepEqual(pyRes.packageMeta, {
      ecosystem: 'python',
      name: 'py-demo',
      version: '0.4.2',
      license: 'MIT'
    });
    assert.deepEqual(pyRes.secretFindings, []);
  } finally {
    fs.rmSync(brokenDir, { recursive: true, force: true });
    fs.rmSync(pyDir, { recursive: true, force: true });
  }
});

test('parseWorktreesPorcelain parses multiple worktree entries', () => {
  const sample = [
    'worktree /repo/main',
    'HEAD abc123',
    'branch refs/heads/main',
    '',
    'worktree /repo/feat-x',
    'HEAD def456',
    'branch refs/heads/feat/x',
    ''
  ].join('\n');

  const parsed = parseWorktreesPorcelain(sample);
  assert.equal(parsed.length, 2);
  assert.equal(parsed[1].branch, 'refs/heads/feat/x');
});

test('planReleaseTag validates SemVer format, pyproject/package alignment, and duplicate git tags', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-guard-tag-'));
  try {
    execFileSync('git', ['init', dir], { stdio: 'ignore' });
    execFileSync('git', ['-C', dir, 'config', 'user.email', 'test@example.com'], { stdio: 'ignore' });
    execFileSync('git', ['-C', dir, 'config', 'user.name', 'Test User'], { stdio: 'ignore' });
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', version: '1.2.0' }));
    execFileSync('git', ['-C', dir, 'add', 'package.json'], { stdio: 'ignore' });
    execFileSync('git', ['-C', dir, 'commit', '-m', 'init'], { stdio: 'ignore' });

    const invalid = planReleaseTag(dir, '1.2.0');
    assert.equal(invalid.ok, false);

    const mismatch = planReleaseTag(dir, 'v1.3.0');
    assert.equal(mismatch.versionMatches, false);
    assert.equal(mismatch.ok, false);

    const ready = planReleaseTag(dir, 'v1.2.0');
    assert.equal(ready.ok, true);
    assert.equal(ready.tagAlreadyExists, false);

    execFileSync('git', ['-C', dir, 'tag', 'v1.2.0'], { stdio: 'ignore' });
    const dup = planReleaseTag(dir, 'v1.2.0');
    assert.equal(dup.ok, false);
    assert.equal(dup.tagAlreadyExists, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI executes --version, audit --json, and sets non-zero exit when repo is not ready', () => {
  const cli = path.resolve(__dirname, '../bin/repo-release-guard.cjs');
  const versionOut = execFileSync(process.execPath, [cli, '--version'], { encoding: 'utf8' }).trim();
  assert.equal(versionOut, pkg.version);

  const cleanOut = execFileSync(process.execPath, [cli, 'audit', path.resolve(__dirname, '..'), '--json'], {
    encoding: 'utf8'
  });
  assert.equal(JSON.parse(cleanOut).ready, true);

  const dirtyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-guard-cli-'));
  try {
    fs.writeFileSync(path.join(dirtyDir, 'README.md'), '# Incomplete');
    assert.throws(
      () => execFileSync(process.execPath, [cli, 'audit', dirtyDir, '--json'], { stdio: ['pipe', 'pipe', 'pipe'] }),
      (err) => err.status === 1 && JSON.parse(err.stdout.toString('utf8')).ready === false
    );
  } finally {
    fs.rmSync(dirtyDir, { recursive: true, force: true });
  }
});

test('stdio MCP server serves initialize, tools/list, ping, audit_repo_hygiene, and validates params', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-guard-mcp-'));
  try {
    fs.writeFileSync(path.join(dir, 'README.md'), '# Clean');
    fs.writeFileSync(path.join(dir, 'LICENSE'), 'MIT');
    fs.writeFileSync(path.join(dir, '.gitignore'), 'node_modules/\n');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'clean', version: '1.0.0', scripts: { test: 'node --test' } }));
    fs.mkdirSync(path.join(dir, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(path.join(dir, '.github', 'workflows', 'ci.yml'), 'name: CI\n');

    const child = spawn(process.execPath, [path.resolve(__dirname, '../bin/mcp-server.cjs')], {
      stdio: ['pipe', 'pipe', 'pipe']
    });

    const responses = [];
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('MCP server test timeout')), 3000);
      let buf = '';
      child.stdout.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        const lines = buf.split(/\r?\n/);
        buf = lines.pop() || '';
        for (const l of lines) {
          if (!l.trim()) continue;
          responses.push(JSON.parse(l));
          if (responses.length === 5) {
            clearTimeout(timer);
            resolve();
          }
        }
      });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) + '\n');
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n');
      child.stdin.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'audit_repo_hygiene', arguments: { repoPath: dir } }
        }) + '\n'
      );
      child.stdin.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: { name: 'audit_repo_hygiene', arguments: { repoPath: dir, extra: 1 } }
        }) + '\n'
      );
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'ping' }) + '\n');
    });

    child.kill();
    assert.equal(responses[0].result.serverInfo.name, 'repo-release-guard');
    assert.equal(responses[0].result.serverInfo.version, pkg.version);
    assert.equal(responses[1].result.tools.length, 3);
    const auditResult = JSON.parse(responses[2].result.content[0].text);
    assert.equal(auditResult.ready, true);
    assert.equal(responses[3].error.code, -32602);
    assert.deepEqual(responses[4].result, {});
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function makeRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-guard-fx-'));
  const all = { 'README.md': 'x', LICENSE: 'x', '.gitignore': 'x', '.github/workflows/ci.yml': 'name: CI\n', ...files };
  for (const [file, content] of Object.entries(all)) {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    fs.writeFileSync(path.join(dir, file), content);
  }
  return dir;
}

function withRepo(files, fn) {
  const dir = makeRepo(files);
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const MANIFEST = '{"name":"a","version":"1.0.0"}';

test('database URL previews never echo anything after the scheme', () => {
  const marker = 'ZZSECRET';
  const url = (scheme, rest) => scheme + '://' + rest;
  const at = '@';
  const cases = [
    url('postgres', 'user:pass1234' + at + marker + 'tail' + at + 'db.local/app'),
    url('postgres', 'user:ab' + at + marker + 'rest' + at + 'db.local/app'),
    url('mongodb', 'u:pass1234' + at + 'host?authToken=' + marker + 'query12345'),
    url('redis', ':' + marker + 'pw' + at + 'cache:6379'),
    url('rediss', 'u:' + marker + 'tls' + at + 'cache:6380'),
    url('mysql', 'u:ab/' + marker + at + 'h/db'),
    url('amqps', 'u:' + marker + at + 'mq/vhost'),
    url('postgres', 'u:Zq9' + at + 'host/db')
  ];
  for (const value of cases) {
    withRepo({ 'package.json': MANIFEST, 'conf.txt': value + '\n' }, (dir) => {
      const res = auditRepoHygiene(dir);
      assert.deepEqual(res.secretFindings.map((f) => f.rule), ['database-url-credentials'], value);
      assert.equal(res.secretFindings[0].preview, value.split('://')[0] + '://***');
      assert.equal(JSON.stringify(res).includes(marker), false);
    });
  }
});

test('database URLs without credentials and very long lines are not flagged or slow', () => {
  const noise = ('redis' + '://:').repeat(20000);
  withRepo({ 'package.json': MANIFEST, 'a.txt': 'postgres' + '://localhost:5432/app\n', 'b.txt': noise }, (dir) => {
    const started = Date.now();
    assert.deepEqual(auditRepoHygiene(dir).secretFindings, []);
    assert.ok(Date.now() - started < 10000);
  });
});

test('bearer tokens are detected inside JSON and JS object literals', () => {
  const token = 'ZZSECRET' + 'abcdefghijklmnopqrstuvwxyz';
  const lines = [
    '{"Authorization": "' + 'Bearer ' + token + '"}',
    "headers: { Authorization: '" + 'Bearer ' + token + "' }",
    "headers['Authorization'] = " + String.fromCharCode(96) + 'Bearer ' + token + String.fromCharCode(96)
  ];
  for (const line of lines) {
    withRepo({ 'package.json': MANIFEST, 'conf.txt': line }, (dir) => {
      const res = auditRepoHygiene(dir);
      assert.deepEqual(res.secretFindings.map((f) => f.rule), ['bearer-token'], line);
      assert.equal(JSON.stringify(res).includes(token), false);
    });
  }
});

test('build output, binary-looking files and folders merely named venv are still scanned', () => {
  const pat = 'ghp_' + '1234567890abcdefghij';
  const files = {
    'package.json': MANIFEST,
    'out/.env': 'A=1',
    'target/k.txt': pat,
    'creds.db': Buffer.concat([Buffer.from([0, 0]), Buffer.from(' ' + pat)]),
    'venv/notes.txt': pat,
    'real/.venv/pyvenv.cfg': 'home = x',
    'real/.venv/lib.txt': pat
  };
  withRepo(files, (dir) => {
    const found = auditRepoHygiene(dir).secretFindings.map((f) => f.file.replace(/\\/g, '/')).sort();
    assert.deepEqual(found, ['creds.db', 'out/.env', 'target/k.txt', 'venv/notes.txt']);
  });
});

test('manifest parsing handles BOM, TOML comments and multiline values, and rejects broken files', () => {
  withRepo({ 'package.json': '\uFEFF' + MANIFEST }, (dir) => {
    assert.equal(auditRepoHygiene(dir).ready, true);
    assert.equal(planReleaseTag(dir, 'v9.9.9').versionMatches, false);
  });
  withRepo({ 'package.json': '{}' }, (dir) => assert.equal(auditRepoHygiene(dir).checks.manifest, false));
  withRepo({ 'package.json': '{"private":true,"workspaces":["a"]}' }, (dir) => assert.equal(auditRepoHygiene(dir).checks.manifest, true));
  const good = [
    '[project] # meta\nname = "a"\nversion = "1.2.3"\n',
    '\uFEFF[ project ]\r\nname = "a"\r\nversion = "1.2.3" # [ not a bracket\r\n',
    'project.name = "a"\nproject.version = "1.2.3"\n',
    'project = { name = "a", version = "1.2.3" }\n',
    '[tool]\npoetry = { name = "a", version = "1.2.3" }\n',
    '[project]\nname = "a"\ndescription = """\n[tool.poetry]\nversion = "0.0.0"\n"""\nkeywords = [\n  "x", # ]\n  "y",\n]\nversion = "1.2.3"\n[[tool.x]]\nversion = "7.7.7"\n'
  ];
  for (const toml of good) {
    withRepo({ 'pyproject.toml': toml }, (dir) => {
      const res = auditRepoHygiene(dir);
      assert.equal(res.checks.manifest, true, toml);
      assert.equal(res.packageMeta.version, '1.2.3', toml);
      assert.equal(planReleaseTag(dir, 'v9.9.9').versionMatches, false);
    });
  }
  const broken = [
    '[project]\nname = "a"\n<<<<<<< HEAD\n[[[broken\n',
    '[project]\nname = "a"\nversion = "1.0.0\n',
    '[project]\nname = "a"\nkeywords = [\n'
  ];
  for (const toml of broken) {
    withRepo({ 'pyproject.toml': toml }, (dir) => {
      assert.equal(auditRepoHygiene(dir).checks.manifest, false, toml);
      const plan = planReleaseTag(dir, 'v1.0.0');
      assert.equal(plan.ok, false);
      assert.match(plan.error, /malformed/);
    });
  }
});

test('triple-quoted pyproject versions are compared against the tag', () => {
  const cases = ['"""1.2.3"""', "'''1.2.3'''", '"""\n1.2.3"""', "'1.2.3'"];
  for (const value of cases) {
    withRepo({ 'pyproject.toml': '[project]\nname = "a"\nversion = ' + value + '\n' }, (dir) => {
      assert.equal(auditRepoHygiene(dir).packageMeta.version, '1.2.3', value);
      assert.equal(planReleaseTag(dir, 'v9.9.9').versionMatches, false, value);
      assert.equal(planReleaseTag(dir, 'v1.2.3').versionMatches, true, value);
    });
  }
});

test('a declared but unreadable manifest version blocks the audit and the tag plan', () => {
  const pyproject = [
    '[project]\nname = "a"\nversion = 1.2.3\n',
    '[project]\nname = "a"\nversion = ""\n',
    '[project]\nname = "a"\nversion = ["1.2.3"]\n',
    '[project]\nname = "a"\nversion = "1.2.3" "x"\n',
    '[project]\nname = 5\nversion = "1.2.3"\n',
    '[[project]]\nname = "a"\nversion = "1.2.3"\n'
  ];
  const fixtures = pyproject.map((body) => ({ 'pyproject.toml': body }));
  for (const version of ['123', '""', 'null', '["1.0.0"]']) {
    fixtures.push({ 'package.json': '{"name":"a","version":' + version + '}' });
  }
  for (const files of fixtures) {
    withRepo(files, (dir) => {
      const label = Object.values(files)[0];
      assert.equal(auditRepoHygiene(dir).checks.manifest, false, label);
      const plan = planReleaseTag(dir, 'v9.9.9');
      assert.equal(plan.ok, false, label);
      assert.match(plan.error, /Manifest/, label);
    });
  }
});

test('mariadb URLs and comma-separated Authorization headers are detected', () => {
  const marker = 'ZZSECRET';
  const lines = [
    ['database-url-credentials', 'mariadb' + '://u:' + marker + '@db/app'],
    ['bearer-token', 'headers.set("Authorization", "' + 'Bearer ' + marker + 'abcdefghijklmnopqrstuvwxyz")']
  ];
  for (const [rule, line] of lines) {
    withRepo({ 'package.json': MANIFEST, 'conf.txt': line }, (dir) => {
      const res = auditRepoHygiene(dir);
      assert.deepEqual(res.secretFindings.map((f) => f.rule), [rule], line);
      assert.equal(JSON.stringify(res).includes(marker), false);
    });
  }
});

test('credential-like manifest values are masked in reports', () => {
  const pat = 'ghp_' + 'ZZSECRET1234567890abcd';
  withRepo({ 'package.json': JSON.stringify({ name: pat, version: pat }) }, (dir) => {
    const res = auditRepoHygiene(dir);
    assert.equal(res.packageMeta.name, '***');
    assert.equal(JSON.stringify(res).includes(pat), false);
    assert.equal(JSON.stringify(planReleaseTag(dir, 'v1.0.0')).includes(pat), false);
  });
});

function runServer(args, chunks) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error('MCP server test timeout'));
    }, 10000);
    child.stdout.on('data', (chunk) => (out += chunk));
    child.stdin.on('error', () => {});
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ out, code });
    });
    let i = 0;
    const next = () => {
      if (i >= chunks.length) return child.stdin.end();
      return child.stdin.write(chunks[i++], () => setTimeout(next, 50));
    };
    next();
  });
}

const SERVER = path.resolve(__dirname, '../bin/mcp-server.cjs');
const rpc = (id, method) => JSON.stringify({ jsonrpc: '2.0', id, method, params: {} });
const framed = (body) => 'Content-Length: ' + Buffer.byteLength(body, 'utf8') + '\r\n\r\n' + body;

test('stdio MCP server supports Content-Length framing and the CLI mcp subcommand', async () => {
  for (const args of [[SERVER], [path.resolve(__dirname, '../bin/repo-release-guard.cjs'), 'mcp']]) {
    const { out, code } = await runServer(args, [framed(rpc(10, 'initialize'))]);
    assert.match(out, /^Content-Length:\s*\d+/);
    assert.ok(out.includes('"version":"' + pkg.version + '"'));
    assert.equal(code, 0);
  }
});

test('a rejected Content-Length frame closes the connection and never runs its body', async () => {
  const smuggled = rpc('SMUGGLED', 'ping') + '\n';
  for (const header of ['3000000', '999999999999999999999', '-5', 'abc']) {
    for (const chunks of [
      ['Content-Length: ' + header + '\r\n\r\n' + smuggled],
      ['Content-Length: ' + header + '\r\n\r\n', 'junk\n' + smuggled]
    ]) {
      const { out, code } = await runServer([SERVER], chunks);
      assert.match(out, /-32600/, header);
      assert.equal(out.includes('SMUGGLED'), false, header);
      assert.equal(code, 1, header);
    }
  }
});

test('oversized NDJSON lines are discarded whole and parse errors do not echo input', async () => {
  const filler = 'a'.repeat(2 * 1024 * 1024 + 100);
  const tail = rpc('SAME-LINE', 'ping') + '\n';
  const { out, code } = await runServer([SERVER], [filler, tail, '{"a":ZZSECRET}\n', rpc(7, 'ping') + '\n']);
  assert.match(out, /-32600/);
  assert.equal(out.includes('SAME-LINE'), false);
  assert.match(out, /-32700/);
  assert.equal(out.includes('ZZSECRET'), false);
  assert.match(out, /"id":7,"result":\{\}/);
  assert.equal(code, 0);
});

test('pyproject sections that declare different versions block the audit and the tag plan', () => {
  const body = (first, second) => `[${first}]\nname = "a"\nversion = "9.9.9"\n[${second}]\nname = "a"\nversion = "1.2.3"\n`;
  for (const toml of [body('tool.poetry', 'project'), body('project', 'tool.poetry')]) {
    withRepo({ 'pyproject.toml': toml }, (dir) => {
      const res = auditRepoHygiene(dir);
      assert.equal(res.checks.manifest, false, toml);
      assert.equal(res.packageMeta.versionConflict, true, toml);
      const plan = planReleaseTag(dir, 'v9.9.9');
      assert.equal(plan.ok, false, toml);
      assert.match(plan.error, /different versions/, toml);
    });
  }
  const same = '[project]\nname = "a"\nversion = "1.2.3"\n[tool.poetry]\nversion = "1.2.3"\n';
  withRepo({ 'pyproject.toml': same }, (dir) => {
    assert.equal(auditRepoHygiene(dir).checks.manifest, true);
    assert.equal(planReleaseTag(dir, 'v9.9.9').versionMatches, false);
  });
});

test('duplicate keys and version subtables in pyproject.toml block the tag plan', () => {
  const cases = [
    '[project]\nname = "a"\nversion = "9.9.9"\nversion = "1.2.3"\n',
    '[project]\nname = "a"\nversion = "1.2.3"\n[project]\nversion = "9.9.9"\n',
    '[project]\nname = "a"\n[project.version]\nvalue = "9.9.9"\n',
    '[project]\nname = "a"\nversion.value = "9.9.9"\n',
    '[project]\nname = "a"\nversion = 1979-05-27\n',
    'tool = "poetry"\n[project]\nname = "a"\nversion = "1.2.3"\n'
  ];
  for (const toml of cases) {
    withRepo({ 'pyproject.toml': toml }, (dir) => {
      assert.equal(auditRepoHygiene(dir).checks.manifest, false, toml);
      assert.equal(planReleaseTag(dir, 'v9.9.9').ok, false, toml);
    });
  }
});

test('quoted dotted keys and large integers do not change the declared version', () => {
  const toml = '"project.version" = "9.9.9"\nbig = 9223372036854775807\n[project]\nname = "a"\nversion = "1.2.3"\n';
  withRepo({ 'pyproject.toml': toml }, (dir) => {
    const res = auditRepoHygiene(dir);
    assert.equal(res.checks.manifest, true);
    assert.equal(res.packageMeta.version, '1.2.3');
    assert.equal(planReleaseTag(dir, 'v9.9.9').versionMatches, false);
  });
});

test('vendored TOML parser matches the recorded upstream file', () => {
  const file = path.resolve(__dirname, '../lib/vendor/smol-toml.cjs');
  const text = fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
  const hash = require('node:crypto').createHash('sha256').update(text).digest('hex');
  assert.equal(hash, 'f9029370259e9a43a2f3e64fa1d39e72f3598188380ace83a0abb8261fa33555');
});

test('database URL credential scanner detects quotes, backticks, and >512 char passwords while ignoring query/fragment @ and placeholders', () => {
  const marker = 'ZZSECRET';
  const at = '@';
  const bt = String.fromCharCode(96);
  const realLeaks = [
    'DB_URL=postgres://user:pa' + "'" + marker + at + 'db.example.com:5432/app',
    'DB_URL=postgres://user:pa' + bt + marker + at + 'db.example.com:5432/app',
    '"postgres://user:pa' + "'" + marker + at + 'db.example.com/app"',
    'postgres://user:' + 'a'.repeat(600) + marker + at + 'db.example.com/app',
    'postgres://prod_svc:password' + at + 'prod-rds.internal:5432/billing'
  ];
  for (const line of realLeaks) {
    withRepo({ 'package.json': MANIFEST, 'conf.txt': line + '\n' }, (dir) => {
      const res = auditRepoHygiene(dir);
      assert.deepEqual(res.secretFindings.map((f) => f.rule), ['database-url-credentials'], line);
      assert.equal(JSON.stringify(res).includes(marker), false);
    });
  }

  const safeLines = [
    'postgres://db.example.com:5432?x=a' + at + 'b',
    'postgres://db.example.com:5432/app?email=alice' + at + 'example.com',
    'redis://[::1]:6379/0#ops' + at + 'team',
    'const u = ' + "'postgres://localhost:5432'" + ', email = ' + "'a" + at + "b'",
    'postgres://user:${PLACEHOLDER}' + at + 'db.example.com:5432/app',
    'postgres://user:${DB_PASSWORD}' + at + 'localhost:5432/app',
    'mysql://user:<password>' + at + 'db.example.com/app',
    'mongodb://user:{{DB_PASS}}' + at + 'db.example.com/app',
    'postgres://user:YOUR_PASSWORD' + at + 'db.example.com/app',
    'postgres://user:password' + at + 'localhost:5432/app',
    'postgres://alice' + at + 'db.example.com:5432/app',
    'postgres://${env:PGUSER}' + at + 'db.example.com:5432/app',
    'postgres://${env:DB_USER}:${env:DB_PASS}' + at + 'db.example.com:5432/app',
    'postgres://${env:DB_HOST}:5432/users/' + at + 'me',
    'postgres://${env:DB_HOST}:${env:DB_PORT}/app?email=alice' + at + 'example.com',
    'postgres://${env:DB_HOST}/users/' + at + 'me',
    'mongodb://{{vault:DB_USER}}:{{vault:DB_PASS}}' + at + 'cluster.internal/app',
    'postgres://user:${env:DB_PASS:fallback}' + at + 'localhost:5432/app'
  ];
  for (const line of safeLines) {
    withRepo({ 'package.json': MANIFEST, 'docs.txt': line + '\n' }, (dir) => {
      const res = auditRepoHygiene(dir);
      assert.deepEqual(res.secretFindings, [], line);
    });
  }
});

test('database URL scanner detects real passwords after templated usernames, driver schemes, and linear unclosed templates', () => {
  const marker = 'ZZSECRET';
  const at = '@';
  const leaks = [
    ['postgres://', 'postgres://${env:DB_USER}:' + marker + 'Pass' + at + 'db.example.com:5432/app'],
    ['postgresql+psycopg2://', 'postgresql+psycopg2://svc:' + marker + 'Pass' + at + 'db.example.com:5432/app'],
    ['mysql+pymysql://', 'mysql+pymysql://${env:DB_USER}:' + marker + 'Pass' + at + '${env:DB_HOST}:3306/app'],
    ['postgres://', 'postgres://user<1:' + marker + '>Pass' + at + 'db.example.com/app'],
    ['postgres://', 'postgres://${DB_AUTH:-app:' + marker + 'Pass}' + at + 'db.prod.internal:5432/app'],
    ['postgres://', 'postgres://${A-app:' + marker + '}' + at + 'db.prod.internal:5432/app'],
    ['postgres://', 'postgres://${env:A:-app:' + marker + '}' + at + 'db.prod.internal:5432/app'],
    ['postgres://', 'postgres://{{app:' + marker + '}}' + at + 'db.prod.internal:5432/app'],
    ['postgres://', 'postgres://$(app:' + marker + ')' + at + 'db.prod.internal:5432/app'],
    ['postgres://', 'postgres://<app:' + marker + '>' + at + 'db.prod.internal:5432/app'],
    ['postgres://', 'postgres://[app:' + marker + ']' + at + 'db.prod.internal:5432/app']
  ];
  for (const [scheme, line] of leaks) {
    withRepo({ 'package.json': MANIFEST, 'conf.txt': line + '\n' }, (dir) => {
      const res = auditRepoHygiene(dir);
      assert.deepEqual(res.secretFindings.map((f) => f.rule), ['database-url-credentials'], line);
      assert.equal(res.secretFindings[0].preview, scheme + '***');
      assert.equal(JSON.stringify(res).includes(marker), false);
    });
  }

  const unclosed = 'postgres://' + '${'.repeat(20000) + 'host:5432/app';
  const dashedUnclosed = 'postgres://' + '${' + 'a-'.repeat(20000) + ':' + at + 'db.example.com/app';
  withRepo({ 'package.json': MANIFEST, 'long.txt': unclosed + '\n' }, (dir) => {
    const started = Date.now();
    assert.deepEqual(auditRepoHygiene(dir).secretFindings, []);
    assert.ok(Date.now() - started < 5000);
  });
  withRepo({ 'package.json': MANIFEST, 'dashed.txt': dashedUnclosed + '\n' }, (dir) => {
    const started = Date.now();
    assert.deepEqual(auditRepoHygiene(dir).secretFindings, []);
    assert.ok(Date.now() - started < 5000);
  });
});

test('CLI rejects missing --git value and unknown flags', () => {
  const cli = path.resolve(__dirname, '../bin/repo-release-guard.cjs');
  for (const args of [['worktrees', '.', '--git'], ['worktrees', '.', '--git='], ['audit', '.', '--unknown-flag']]) {
    assert.throws(
      () => execFileSync(process.execPath, [cli, ...args], { stdio: ['pipe', 'pipe', 'pipe'] }),
      (err) => err.status === 1
    );
  }
  assert.throws(
    () => execFileSync(process.execPath, [cli, 'audit', '.', '--token=ZZSECRETVALUE'], { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }),
    (err) => err.status === 1 && String(err.stderr).includes('Unknown option: --token') && !String(err.stderr).includes('ZZSECRETVALUE')
  );
});
