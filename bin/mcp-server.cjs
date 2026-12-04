#!/usr/bin/env node
'use strict';

const pkg = require('../package.json');
const { auditRepoHygiene, listWorktrees, planReleaseTag } = require('../lib/audit.cjs');

const MAX_BUFFER_BYTES = 2 * 1024 * 1024;
const MAX_HEADER_BYTES = 8 * 1024;

const TOOLS = [
  {
    name: 'audit_repo_hygiene',
    description: 'Audit a local repository for README, LICENSE, .gitignore, CI workflows, manifest metadata, committed .env files, and accidental secret patterns.',
    inputSchema: {
      type: 'object',
      required: ['repoPath'],
      properties: { repoPath: { type: 'string' } },
      additionalProperties: false
    }
  },
  {
    name: 'list_worktrees',
    description: 'List active git worktrees for a local repository.',
    inputSchema: {
      type: 'object',
      required: ['repoPath'],
      properties: { repoPath: { type: 'string' } },
      additionalProperties: false
    }
  },
  {
    name: 'plan_release_tag',
    description: 'Verify SemVer tag alignment with package.json/pyproject.toml, tag uniqueness, and working tree cleanliness before tagging a release.',
    inputSchema: {
      type: 'object',
      required: ['repoPath', 'tag'],
      properties: {
        repoPath: { type: 'string' },
        tag: { type: 'string' }
      },
      additionalProperties: false
    }
  }
];

function writeMessage(payload, framing = 'ndjson') {
  const json = JSON.stringify(payload);
  if (framing === 'content-length') {
    const len = Buffer.byteLength(json, 'utf8');
    process.stdout.write(`Content-Length: ${len}\r\n\r\n${json}`);
    return;
  }
  process.stdout.write(json + '\n');
}

function respond(id, result, framing = 'ndjson') {
  writeMessage({ jsonrpc: '2.0', id: id === undefined ? null : id, result }, framing);
}

function respondError(id, code, message, framing = 'ndjson') {
  writeMessage({ jsonrpc: '2.0', id: id === undefined ? null : id, error: { code, message } }, framing);
}

function startsWithContentLength(buf) {
  return buf.subarray(0, 15).toString('ascii').toLowerCase() === 'content-length:';
}

function drainJsonRpcFrames(buf) {
  const frames = [];
  let cursor = 0;
  // After a broken Content-Length header the body boundary is unknown: nothing that follows may run.
  const fatal = (error) => {
    frames.push({ framing: 'content-length', code: -32600, error, fatal: true });
    return { frames, rest: buf.subarray(buf.length) };
  };

  while (cursor < buf.length) {
    while (cursor < buf.length && (buf[cursor] === 13 || buf[cursor] === 10 || buf[cursor] === 32 || buf[cursor] === 9)) {
      cursor += 1;
    }
    if (cursor >= buf.length) break;

    const slice = buf.subarray(cursor);
    if (startsWithContentLength(slice)) {
      const headerEndCrlf = slice.indexOf('\r\n\r\n');
      const headerEndLf = slice.indexOf('\n\n');
      let headerEnd = -1;
      let sepLen = 0;
      if (headerEndCrlf !== -1 && (headerEndLf === -1 || headerEndCrlf < headerEndLf)) {
        headerEnd = headerEndCrlf;
        sepLen = 4;
      } else if (headerEndLf !== -1) {
        headerEnd = headerEndLf;
        sepLen = 2;
      }
      if (headerEnd > MAX_HEADER_BYTES || (headerEnd === -1 && slice.length > MAX_HEADER_BYTES)) {
        return fatal('Content-Length header block is too large');
      }
      if (headerEnd === -1) break;

      const headerStr = slice.subarray(0, headerEnd).toString('ascii');
      const lenText = headerStr.match(/content-length:([^\r\n]*)/i)[1].trim();
      const bodyLen = /^\d+$/.test(lenText) ? Number(lenText) : NaN;
      if (Number.isNaN(bodyLen)) return fatal('Invalid Content-Length header');
      if (bodyLen > MAX_BUFFER_BYTES) return fatal('Content-Length exceeds maximum buffer size');
      const bodyStart = headerEnd + sepLen;
      if (slice.length < bodyStart + bodyLen) break;

      const bodyStr = slice.subarray(bodyStart, bodyStart + bodyLen).toString('utf8').trim();
      cursor += bodyStart + bodyLen;
      try {
        frames.push({ framing: 'content-length', message: JSON.parse(bodyStr) });
      } catch {
        frames.push({ framing: 'content-length', code: -32700, error: 'Parse error: invalid JSON' });
      }
      continue;
    }

    const nlIdx = slice.indexOf(10);
    if (nlIdx === -1) break;
    cursor += nlIdx + 1;
    if (nlIdx > MAX_BUFFER_BYTES) {
      frames.push({ framing: 'ndjson', code: -32600, error: `Request line exceeds ${MAX_BUFFER_BYTES} bytes limit` });
      continue;
    }
    const line = slice.subarray(0, nlIdx).toString('utf8').trim();
    if (!line) continue;
    try {
      frames.push({ framing: 'ndjson', message: JSON.parse(line) });
    } catch {
      frames.push({ framing: 'ndjson', code: -32700, error: 'Parse error: invalid JSON' });
    }
  }

  return { frames, rest: buf.subarray(cursor) };
}

function createFrameReader() {
  let buffer = Buffer.alloc(0);
  let discardingLine = false;
  let closed = false;

  return function push(input) {
    if (closed) return [];
    let chunk = input;
    if (discardingLine) {
      const nlIdx = chunk.indexOf(10);
      if (nlIdx === -1) return [];
      discardingLine = false;
      chunk = chunk.subarray(nlIdx + 1);
    }
    const { frames, rest } = drainJsonRpcFrames(Buffer.concat([buffer, chunk]));
    buffer = rest;
    if (frames.some((frame) => frame.fatal)) {
      closed = true;
    } else if (buffer.length > MAX_BUFFER_BYTES && !startsWithContentLength(buffer)) {
      // Drop the whole oversized line, including the part that has not arrived yet.
      buffer = Buffer.alloc(0);
      discardingLine = true;
      frames.push({ framing: 'ndjson', code: -32600, error: `Request line exceeds ${MAX_BUFFER_BYTES} bytes limit` });
    }
    return frames;
  };
}

function validateToolArgs(toolName, args) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) {
    return 'Tool arguments must be a plain JSON object.';
  }
  const toolDef = TOOLS.find((t) => t.name === toolName);
  if (!toolDef) return null;

  const allowedKeys = new Set(Object.keys(toolDef.inputSchema.properties || {}));
  for (const key of Object.keys(args)) {
    if (!allowedKeys.has(key)) {
      return `Unexpected parameter: ${key}`;
    }
  }
  for (const reqKey of toolDef.inputSchema.required || []) {
    if (typeof args[reqKey] !== 'string' || !args[reqKey].trim()) {
      return `Missing or invalid required string parameter: ${reqKey}`;
    }
  }
  return null;
}

function handleMessage(msg, framing = 'ndjson') {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
    return respondError(null, -32600, 'Invalid JSON-RPC request object', framing);
  }
  if (msg.method === 'initialize') {
    return respond(
      msg.id,
      {
        protocolVersion: '2024-11-05',
        serverInfo: { name: 'repo-release-guard', version: pkg.version },
        capabilities: { tools: {} }
      },
      framing
    );
  }
  if (msg.method === 'notifications/initialized') return;
  if (msg.method === 'ping') {
    return respond(msg.id, {}, framing);
  }
  if (msg.method === 'tools/list') {
    return respond(msg.id, { tools: TOOLS }, framing);
  }
  if (msg.method === 'tools/call') {
    if (!msg.params || typeof msg.params !== 'object' || Array.isArray(msg.params)) {
      return respondError(msg.id, -32602, 'Invalid params: expected object', framing);
    }
    const { name, arguments: args = {} } = msg.params;
    if (typeof name !== 'string' || !name) {
      return respondError(msg.id, -32602, 'Invalid params: tool name is required', framing);
    }
    const toolExists = TOOLS.some((t) => t.name === name);
    if (!toolExists) {
      return respondError(msg.id, -32601, `Unknown tool: ${name}`, framing);
    }
    const validationError = validateToolArgs(name, args);
    if (validationError) {
      return respondError(msg.id, -32602, validationError, framing);
    }

    try {
      let payload;
      if (name === 'audit_repo_hygiene') {
        payload = auditRepoHygiene(args.repoPath);
      } else if (name === 'list_worktrees') {
        payload = listWorktrees(args.repoPath, process.env.GIT_BIN || 'git');
      } else if (name === 'plan_release_tag') {
        payload = planReleaseTag(args.repoPath, args.tag, process.env.GIT_BIN || 'git');
      }
      return respond(
        msg.id,
        {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }]
        },
        framing
      );
    } catch (err) {
      return respond(
        msg.id,
        {
          isError: true,
          content: [{ type: 'text', text: err.message }]
        },
        framing
      );
    }
  }
  if (msg.id !== undefined) {
    respondError(msg.id, -32601, `Method not found: ${msg.method}`, framing);
  }
}

function startServer() {
  const push = createFrameReader();
  process.stdout.on('error', (err) => {
    if (err && err.code === 'EPIPE') process.exit(0);
  });
  process.stdin.on('data', (chunk) => {
    for (const frame of push(chunk)) {
      if (!frame.error) {
        handleMessage(frame.message, frame.framing);
        continue;
      }
      respondError(null, frame.code, frame.error, frame.framing);
      if (frame.fatal) {
        process.exitCode = 1;
        process.stdin.destroy();
      }
    }
  });
}

if (require.main === module) startServer();

module.exports = { MAX_BUFFER_BYTES, TOOLS, createFrameReader, drainJsonRpcFrames, handleMessage, startServer, validateToolArgs };
