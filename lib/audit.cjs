'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', 'coverage', '.next']);
const VENV_DIR_NAMES = new Set(['.venv', 'venv']);

const ENV_SAFE_TEMPLATES = /^\.env\.(?:example|sample|template|dist)$/i;
const MAX_SCAN_FILE_BYTES = 512 * 1024;

const SECRET_CHECKS = [
  { id: 'private-key', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { id: 'github-pat', re: /\b(?:ghp|github_pat)_[A-Za-z0-9_]{16,}/ },
  { id: 'github-token', re: /\b(?:gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}/ },
  { id: 'anthropic-key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/ },
  { id: 'openrouter-key', re: /\bsk-or-v1-[A-Za-z0-9]{20,}/ },
  { id: 'openai-key', re: /\bsk-(?!ant-|or-v1-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}/ },
  { id: 'stripe-key', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/ },
  { id: 'groq-key', re: /\bgsk_[A-Za-z0-9]{20,}/ },
  { id: 'xai-key', re: /\bxai-[A-Za-z0-9]{20,}/ },
  { id: 'aws-key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: 'google-api-key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: 'huggingface-token', re: /\bhf_[A-Za-z0-9]{20,}\b/ },
  { id: 'npm-token', re: /\bnpm_[A-Za-z0-9]{20,}\b/ },
  { id: 'slack-token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { id: 'discord-webhook', re: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{20,}/ },
  { id: 'bearer-token', re: /\bAuthorization["'`]?\]?\s*[:=,]\s*["'`]?Bearer\s+[A-Za-z0-9._~+/-]{20,}=*/i },
  // Bounded quantifiers keep long lines without "@" from backtracking quadratically.
  { id: 'database-url-credentials', re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^:\s/@"'`]{0,256}:[^\s"'`]{1,512}@/i }
];

// Only a real virtualenv (third-party packages) is skipped; a folder that merely has the name is scanned.
function isVirtualenvDir(name, full) {
  return VENV_DIR_NAMES.has(name) && fs.existsSync(path.join(full, 'pyvenv.cfg'));
}

function walkFiles(rootDir, currentDir = rootDir, acc = []) {
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(currentDir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (isVirtualenvDir(entry.name, full)) continue;
      walkFiles(rootDir, full, acc);
    } else if (entry.isFile()) {
      acc.push(path.relative(rootDir, full));
    }
  }
  return acc;
}

function maskToken(raw) {
  if (!raw || raw.length <= 12) return '***';
  return `${raw.slice(0, 4)}***${raw.slice(-2)}`;
}

function redactSecretMatch(ruleId, rawMatch) {
  const text = String(rawMatch || '');
  if (ruleId === 'private-key') return '-----BEGIN ***PRIVATE KEY-----';
  if (ruleId === 'database-url-credentials') {
    // Unencoded "@", "/", "?" or "#" make the userinfo/host boundary ambiguous, so only the scheme is echoed.
    return `${text.slice(0, text.indexOf('://'))}://***`;
  }
  if (ruleId === 'bearer-token') {
    return text.replace(/(Bearer\s+)(\S+)/i, (_, prefix, tok) => `${prefix}${maskToken(tok)}`);
  }
  if (ruleId === 'discord-webhook') {
    return text.replace(/(\/webhooks\/\d+\/)([A-Za-z0-9_-]+)/, (_, prefix, tok) => `${prefix}${maskToken(tok)}`);
  }
  return maskToken(text);
}

function findFirstSecretMatch(content, check) {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const m = check.re.exec(lines[i]);
    if (m) {
      return {
        line: i + 1,
        preview: redactSecretMatch(check.id, m[0])
      };
    }
  }
  return null;
}

const TOML_KEY_PART = String.raw`(?:"(?:[^"\\]|\\.)*"|'[^']*'|[A-Za-z0-9_-]+)`;
const TOML_KEY_PATH = `${TOML_KEY_PART}(?:\\s*\\.\\s*${TOML_KEY_PART})*`;
const TOML_TABLE = new RegExp(`^\\[\\s*(${TOML_KEY_PATH})\\s*\\]$`);
const TOML_ARRAY_TABLE = new RegExp(`^\\[\\[\\s*(${TOML_KEY_PATH})\\s*\\]\\]$`);
const TOML_ASSIGNMENT = new RegExp(`^(${TOML_KEY_PATH})\\s*=\\s*([\\s\\S]+)$`);

function normalizeTomlKey(keyPath) {
  return keyPath
    .match(new RegExp(TOML_KEY_PART, 'g'))
    .map((part) => part.replace(/^(["'])([\s\S]*)\1$/, '$2'))
    .join('.');
}

// Structural check only (strings, comments, bracket balance); this is not a full TOML validator.
function splitTomlStatements(text) {
  const statements = [];
  let current = '';
  let quote = null;
  let depth = 0;
  let wellFormed = true;
  const flush = () => {
    if (current.trim()) statements.push(current.trim());
    current = '';
  };
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\' && quote[0] === '"') {
        current += ch + (text[i + 1] || '');
        i += 1;
      } else if (text.startsWith(quote, i)) {
        current += quote;
        i += quote.length - 1;
        while (quote.length === 3 && text[i + 1] === quote[0]) current += text[(i += 1)];
        quote = null;
      } else if (ch === '\n' && quote.length === 1) {
        wellFormed = false;
        quote = null;
        flush();
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = text.startsWith(ch.repeat(3), i) ? ch.repeat(3) : ch;
      current += quote;
      i += quote.length - 1;
    } else if (ch === '#') {
      while (i + 1 < text.length && text[i + 1] !== '\n') i += 1;
    } else if (ch === '\n') {
      if (depth > 0) current += ' ';
      else flush();
    } else {
      if (ch === '[' || ch === '{') depth += 1;
      else if (ch === ']' || ch === '}') depth -= 1;
      if (depth < 0) {
        wellFormed = false;
        depth = 0;
      }
      current += ch;
    }
  }
  if (quote || depth > 0) wellFormed = false;
  flush();
  return { statements, wellFormed };
}

// Returns the text of a value that is exactly one TOML string, otherwise null.
function readTomlString(value) {
  const match = value.match(/^"""\n?([\s\S]*?)"""$|^'''\n?([\s\S]*?)'''$|^"((?:[^"\\]|\\.)*)"$|^'([^']*)'$/);
  return match ? match.slice(1).find((part) => part !== undefined) : null;
}

// Shapes that could hide name/version from this reader; they must block instead of being ignored.
function hidesProjectTable(key, value) {
  if (key === 'project' || key === 'tool.poetry') return true;
  return key === 'tool' && /\bpoetry\b/.test(value);
}

function parsePyprojectMeta(text) {
  const meta = { ecosystem: 'python', name: null, version: null, license: null };
  const { statements, wellFormed } = splitTomlStatements(String(text || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n'));
  let valid = wellFormed;
  let table = '';
  for (const statement of statements) {
    const header = statement.match(TOML_TABLE);
    if (header) {
      table = normalizeTomlKey(header[1]);
      continue;
    }
    const arrayHeader = statement.match(TOML_ARRAY_TABLE);
    if (arrayHeader) {
      const arrayName = normalizeTomlKey(arrayHeader[1]);
      if (arrayName === 'project' || arrayName === 'tool.poetry') valid = false;
      table = `[[${arrayName}]]`;
      continue;
    }
    const assignment = statement.match(TOML_ASSIGNMENT);
    if (!assignment) {
      valid = false;
      continue;
    }
    const key = [table, normalizeTomlKey(assignment[1])].filter(Boolean).join('.');
    const value = assignment[2].trim();
    if (hidesProjectTable(key, value)) valid = false;
    const target = key.match(/^(?:project|tool\.poetry)\.(name|version|license|license\.text)$/);
    if (!target) continue;
    const field = target[1] === 'license.text' ? 'license' : target[1];
    let parsed = readTomlString(value);
    if (field !== 'license') {
      // A declared name/version that cannot be read must never pass as "no version".
      if (!parsed) {
        valid = false;
        continue;
      }
    } else if (parsed === null && value.startsWith('{')) {
      const textField = value.match(/\btext\s*=\s*(["'])(.*?)\1/);
      if (textField) parsed = textField[2];
    }
    if (meta[field] === null) meta[field] = parsed;
  }
  if (!valid) meta.invalidToml = true;
  return meta;
}

// Manifest fields are echoed in reports, so anything that looks like a credential is masked.
function safeMetaValue(value) {
  if (typeof value !== 'string') return null;
  return SECRET_CHECKS.some((check) => check.re.test(value)) ? '***' : value;
}

function redactMeta(meta) {
  for (const key of ['name', 'version', 'license']) meta[key] = safeMetaValue(meta[key]);
  return meta;
}

function readManifestMeta(abs) {
  const pkgPath = path.join(abs, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8').replace(/^\uFEFF/, ''));
      if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) {
        return { valid: false, meta: { invalidJson: true } };
      }
      if (Object.hasOwn(pkg, 'version') && (typeof pkg.version !== 'string' || !pkg.version.trim())) {
        return { valid: false, meta: { ecosystem: 'node', invalidVersion: true } };
      }
      const meta = redactMeta({ ecosystem: 'node', name: pkg.name, version: pkg.version, license: pkg.license });
      meta.hasTestScript = Boolean(pkg.scripts && pkg.scripts.test);
      return { valid: Boolean(meta.name || meta.version || pkg.private === true), meta };
    } catch {
      return { valid: false, meta: { invalidJson: true } };
    }
  }

  const pyPath = path.join(abs, 'pyproject.toml');
  if (fs.existsSync(pyPath)) {
    const raw = fs.readFileSync(pyPath, 'utf8');
    if (!raw.replace(/^\uFEFF/, '').trim()) {
      return { valid: false, meta: { ecosystem: 'python', emptyPyproject: true } };
    }
    const meta = redactMeta(parsePyprojectMeta(raw));
    return { valid: !meta.invalidToml && Boolean(meta.name || meta.version), meta };
  }

  return { valid: false, meta: null };
}

function auditRepoHygiene(repoPath) {
  const abs = path.resolve(repoPath);
  if (!fs.existsSync(abs) || !fs.statSync(abs).isDirectory()) {
    throw new Error(`Repository directory does not exist: ${abs}`);
  }

  const hasFile = (rel) => fs.existsSync(path.join(abs, rel));
  const workflowsDir = path.join(abs, '.github/workflows');
  const hasWorkflows =
    hasFile('.github/workflows') &&
    fs.statSync(workflowsDir).isDirectory() &&
    fs.readdirSync(workflowsDir).some((f) => /\.ya?ml$/i.test(f));

  const manifestInfo = readManifestMeta(abs);

  const checks = {
    readme: hasFile('README.md'),
    license: hasFile('LICENSE') || hasFile('LICENSE.md'),
    gitignore: hasFile('.gitignore'),
    ciWorkflows: hasWorkflows,
    manifest: manifestInfo.valid
  };

  const secretFindings = [];
  for (const rel of walkFiles(abs)) {
    const base = path.basename(rel);
    if (/^\.env(?:\..+)?$/i.test(base) && !ENV_SAFE_TEMPLATES.test(base)) {
      secretFindings.push({ file: rel, rule: 'committed-env-file', line: null, preview: null });
    }
    const full = path.join(abs, rel);
    const st = fs.statSync(full);
    if (st.size > MAX_SCAN_FILE_BYTES) continue;

    let content;
    try {
      content = fs.readFileSync(full, 'utf8');
    } catch {
      continue;
    }

    for (const check of SECRET_CHECKS) {
      const hit = findFirstSecretMatch(content, check);
      if (hit) {
        secretFindings.push({
          file: rel,
          rule: check.id,
          line: hit.line,
          preview: hit.preview
        });
      }
    }
  }

  const missing = Object.entries(checks)
    .filter(([, ok]) => !ok)
    .map(([name]) => name);

  return {
    repoPath: abs,
    ready: missing.length === 0 && secretFindings.length === 0,
    checks,
    missing,
    packageMeta: manifestInfo.meta,
    secretFindings
  };
}

function parseWorktreesPorcelain(output) {
  const blocks = String(output || '')
    .trim()
    .split(/\r?\n\r?\n/)
    .filter(Boolean);

  return blocks.map((block) => {
    const item = { bare: false, detached: false };
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith('worktree ')) item.path = line.slice(9).trim();
      else if (line.startsWith('HEAD ')) item.head = line.slice(5).trim();
      else if (line.startsWith('branch ')) item.branch = line.slice(7).trim();
      else if (line === 'bare') item.bare = true;
      else if (line === 'detached') item.detached = true;
    }
    return item;
  });
}

function planReleaseTag(repoPath, tag, gitBin = 'git') {
  const abs = path.resolve(repoPath);
  if (!/^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(String(tag || ''))) {
    return { ok: false, error: 'Tag must follow SemVer vX.Y.Z format.' };
  }

  const manifestInfo = readManifestMeta(abs);
  if (manifestInfo.meta && manifestInfo.meta.invalidJson) {
    return { ok: false, tag, error: 'Manifest package.json contains invalid JSON.' };
  }
  if (manifestInfo.meta && manifestInfo.meta.invalidVersion) {
    return { ok: false, tag, error: 'Manifest package.json version must be a non-empty string.' };
  }
  if (manifestInfo.meta && manifestInfo.meta.invalidToml) {
    return { ok: false, tag, error: 'Manifest pyproject.toml is malformed or declares name/version in an unsupported form.' };
  }
  const pkgVersion = manifestInfo.meta && manifestInfo.meta.version ? manifestInfo.meta.version : null;

  let dirtyFiles = [];
  let tagAlreadyExists = false;
  let gitError = null;
  try {
    const statusOut = execFileSync(gitBin, ['-C', abs, 'status', '--porcelain'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe']
    });
    dirtyFiles = statusOut
      .split(/\r?\n/)
      .map((l) => l.trimEnd())
      .filter(Boolean);

    const existingTag = execFileSync(gitBin, ['-C', abs, 'tag', '-l', tag], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe']
    }).trim();
    tagAlreadyExists = existingTag === tag;
  } catch (err) {
    gitError = err.message;
  }

  const versionMatches = pkgVersion ? `v${pkgVersion}` === tag : true;
  return {
    ok: !gitError && dirtyFiles.length === 0 && versionMatches && !tagAlreadyExists,
    tag,
    packageVersion: pkgVersion,
    versionMatches,
    tagAlreadyExists,
    cleanWorkingTree: dirtyFiles.length === 0,
    dirtyCount: dirtyFiles.length,
    gitError
  };
}

function listWorktrees(repoPath, gitBin = 'git') {
  const abs = path.resolve(repoPath);
  if (!fs.existsSync(abs) || !fs.statSync(abs).isDirectory()) {
    throw new Error(`Repository directory does not exist: ${abs}`);
  }
  const out = execFileSync(gitBin, ['-C', abs, 'worktree', 'list', '--porcelain'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe']
  });
  return parseWorktreesPorcelain(out);
}

module.exports = {
  auditRepoHygiene,
  parseWorktreesPorcelain,
  listWorktrees,
  planReleaseTag,
  redactSecretMatch
};
