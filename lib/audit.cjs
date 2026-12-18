'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { parse: parseToml } = require('./vendor/smol-toml.cjs');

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
  { id: 'database-url-credentials', match: findDatabaseUrlCredential }
];

const DB_SCHEME_RE = /\b(?:postgres(?:ql)?(?:\+[a-z0-9_]+)?|mysql(?:\+[a-z0-9_]+)?|mariadb(?:\+[a-z0-9_]+)?|mongodb(?:\+srv)?|rediss?|amqps?):\/\//gi;
const PLACEHOLDER_PASS_RE = /^(?:\$\{[^}]+\}|\{\{[^}]+\}\}|<[^>]+>|\[[^\]]+\]|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z0-9_]+%|\$\([^)]+\)|your[-_]?pass(?:word)?|your[-_]?secret|placeholder|redacted|changeme|change[-_]?me|\*{3,}|x{3,}|•{3,})$/i;
const PORT_OR_TEMPLATE_RE = /^(?:\d{1,5}|\$\{[^}]+\}|\{\{[^}]+\}\}|\$[A-Za-z0-9_]+)$/;
const GENERIC_DOC_PASS_RE = /^(?:pass(?:word|wd)?|pwd|secret)$/i;
const GENERIC_DOC_USER_RE = /^(?:|user(?:name)?|db_?user|admin|root|postgres|mysql|mariadb|mongo(?:db)?|redis|amqp|guest)$/i;
const GENERIC_DOC_HOST_RE = /^(?:localhost|127\.0\.0\.1|\[::1\]|host|hostname|db|example\.(?:com|org|net)|[a-z0-9-]+\.example\.(?:com|org|net))$/i;

const TEMPLATE_REF_RE = /\$\{(?:(?:env|vault|secrets?|file|ssm):)?[A-Za-z_/][\w./]*(?::?[-=+][^${}:]*)?\}|\{\{(?:(?:env|vault|secrets?|file|ssm):)?[A-Za-z_/][\w./-]*\}\}|\$\([A-Za-z_]\w*\)|<(?:env|vault|secrets?):[A-Za-z_/][\w./-]*>/g;

// Skip colons inside template placeholders (${env:X}, {{vault:X}}, $(cmd), <tag>) or leading IPv6/bracket tokens.
function findTemplateAwareColon(value) {
  let noCurly = false;
  let noDoubleCurly = false;
  let noParen = false;

  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    if (ch === ':') return i;
    if (ch === '$' && value[i + 1] === '{' && !noCurly) {
      const closeIdx = value.indexOf('}', i + 2);
      if (closeIdx !== -1) { i = closeIdx; continue; }
      noCurly = true;
    } else if (ch === '{' && value[i + 1] === '{' && !noDoubleCurly) {
      const closeIdx = value.indexOf('}}', i + 2);
      if (closeIdx !== -1) { i = closeIdx + 1; continue; }
      noDoubleCurly = true;
    } else if (ch === '$' && value[i + 1] === '(' && !noParen) {
      const closeIdx = value.indexOf(')', i + 2);
      if (closeIdx !== -1) { i = closeIdx; continue; }
      noParen = true;
    } else if (i === 0 && ch === '<') {
      const closeIdx = value.indexOf('>', 1);
      if (closeIdx !== -1) { i = closeIdx; continue; }
    } else if (i === 0 && ch === '[') {
      const closeIdx = value.indexOf(']', 1);
      if (closeIdx !== -1) { i = closeIdx; continue; }
    }
  }
  return -1;
}

function isHostOrHostPort(beforePath) {
  const colonIdx = findTemplateAwareColon(beforePath);
  if (colonIdx === -1) return true;
  const hostCandidate = beforePath.slice(0, colonIdx);
  const portCandidate = beforePath.slice(colonIdx + 1);
  return Boolean(hostCandidate) && PORT_OR_TEMPLATE_RE.test(portCandidate);
}

function isPlaceholderDbPassword(pass, user, hostPart) {
  if (PLACEHOLDER_PASS_RE.test(pass)) return true;
  if (!GENERIC_DOC_PASS_RE.test(pass)) return false;
  const hostOnly = hostPart.startsWith('[')
    ? hostPart.replace(/\]:\d+$/, ']')
    : hostPart.replace(/:\d+$/, '');
  return GENERIC_DOC_USER_RE.test(user) && GENERIC_DOC_HOST_RE.test(hostOnly);
}

function findDatabaseUrlCredential(line) {
  const text = String(line || '');
  for (const m of text.matchAll(DB_SCHEME_RE)) {
    const start = m.index;
    const prevChar = start > 0 ? text[start - 1] : '';
    const closingQuote = prevChar === '"' || prevChar === "'" || prevChar === '`' ? prevChar : null;
    const closingPair = prevChar === '(' ? ')' : prevChar === '<' ? '>' : null;
    const restStart = start + m[0].length;

    let end = restStart;
    while (end < text.length) {
      const ch = text[end];
      if (/\s/.test(ch)) break;
      if (closingQuote && ch === closingQuote && text[end - 1] !== '\\') break;
      if (closingPair && ch === closingPair) break;
      if (ch === ':' && text.slice(end, end + 3) === '://') break;
      end += 1;
    }

    const rawUrl = text.slice(restStart, end);
    const pathStart = rawUrl.search(/[/?#]/);
    const beforePath = pathStart === -1 ? rawUrl : rawUrl.slice(0, pathStart);

    let authority;
    if (beforePath.includes('@')) {
      authority = beforePath;
    } else {
      // If authority before /, ?, or # is a host or host:port, any "@" belongs to path/query/fragment.
      if (isHostOrHostPort(beforePath)) continue;
      const qIdx = rawUrl.search(/[?#]/);
      const beforeQuery = qIdx === -1 ? rawUrl : rawUrl.slice(0, qIdx);
      if (!beforeQuery.includes('@')) continue;
      authority = beforeQuery;
    }

    const atIdx = authority.lastIndexOf('@');
    const userinfo = authority.slice(0, atIdx);
    const hostPart = authority.slice(atIdx + 1).split(/[/?#]/, 1)[0];
    if (!hostPart) continue;

    let colonIdx = findTemplateAwareColon(userinfo);
    // A colon hidden in something that is not a plain reference (e.g. ${A:-user:pass}) still splits the credential.
    if (colonIdx === -1 && userinfo.includes(':') && userinfo.replace(TEMPLATE_REF_RE, '').includes(':')) {
      colonIdx = userinfo.indexOf(':');
    }
    if (colonIdx === -1) continue;
    const user = userinfo.slice(0, colonIdx);
    const pass = userinfo.slice(colonIdx + 1);
    if (!pass || isPlaceholderDbPassword(pass, user, hostPart)) continue;

    // Unencoded "@", "/", "?" or "#" make the userinfo/host boundary ambiguous, so only the scheme is echoed.
    return `${m[0]}***`;
  }
  return null;
}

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
    if (typeof check.match === 'function') {
      const preview = check.match(lines[i]);
      if (preview) return { line: i + 1, preview };
      continue;
    }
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

// TOML tables only: arrays and date objects are not tables.
function isTable(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !(value instanceof Date);
}

function parsePyprojectMeta(text) {
  const meta = { ecosystem: 'python', name: null, version: null, license: null };
  let doc;
  try {
    // Only strings are read, so large integers must not reject an otherwise valid file.
    doc = parseToml(String(text || ''), { integersAsBigInt: true });
  } catch {
    meta.invalidToml = true;
    return meta;
  }

  // A declared section or name/version that cannot be read must never pass as "no version".
  let valid = true;
  const readTable = (parent, key) => {
    if (!parent || !Object.hasOwn(parent, key)) return null;
    if (isTable(parent[key])) return parent[key];
    valid = false;
    return null;
  };
  const project = readTable(doc, 'project');
  const poetry = readTable(readTable(doc, 'tool'), 'poetry');
  const versions = new Set();

  for (const section of [project, poetry]) {
    if (!section) continue;
    for (const field of ['name', 'version']) {
      if (!Object.hasOwn(section, field)) continue;
      const value = section[field];
      if (typeof value !== 'string' || !value.trim()) {
        valid = false;
        continue;
      }
      if (field === 'version') versions.add(value);
      if (meta[field] === null) meta[field] = value;
    }
    const license = isTable(section.license) ? section.license.text : section.license;
    if (meta.license === null && typeof license === 'string') meta.license = license;
  }

  if (versions.size > 1) {
    meta.version = null;
    meta.versionConflict = true;
    valid = false;
  }
  if (!valid) meta.invalidToml = true;
  return meta;
}

// Manifest fields are echoed in reports, so anything that looks like a credential is masked.
function safeMetaValue(value) {
  if (typeof value !== 'string') return null;
  const matched = SECRET_CHECKS.some((check) =>
    typeof check.match === 'function' ? Boolean(check.match(value)) : check.re.test(value)
  );
  return matched ? '***' : value;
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
  if (manifestInfo.meta && manifestInfo.meta.versionConflict) {
    return { ok: false, tag, error: 'Manifest pyproject.toml declares different versions in [project] and [tool.poetry].' };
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
