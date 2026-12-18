# repo-release-guard

[![repo-release-guard MCP server](https://glama.ai/mcp/servers/@deusbr/repo-release-guard/badges/score.svg)](https://glama.ai/mcp/servers/@deusbr/repo-release-guard)

[![CI](https://github.com/deusbr/repo-release-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/deusbr/repo-release-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 18](https://img.shields.io/badge/node-%3E%3D18.0.0-339933?logo=node.js&logoColor=white)](package.json)

Portable AI Skill (`SKILL.md`), CLI, and zero-dependency `stdio` **Model Context Protocol (MCP)** server (supporting both NDJSON and `Content-Length` framing with 2 MB frame limits, connection close on a broken `Content-Length` header, and strict parameter validation) for pre-release repository hygiene audits, `git worktree` inspection, and SemVer readiness checks.

## Tools & Capabilities

- `audit_repo_hygiene`: Verifies `README.md`, `LICENSE`, `.gitignore`, `.github/workflows/*.yml`, and manifest validity (`package.json` or `pyproject.toml`), skips `.git`, `node_modules`, `dist`, `build`, `coverage`, `.next` and real virtualenvs (`.venv`/`venv` containing `pyvenv.cfg`), scans files up to 512 KB, flags committed `.env` files (excluding `.env.example`/`.sample`/`.template`/`.dist`), and scans for accidental credential patterns (Private Keys, GitHub, OpenAI, Anthropic, OpenRouter, Groq, xAI, Stripe, AWS, Google/Gemini, Hugging Face, npm, Slack, Discord webhooks, Bearer headers, and DB URL credentials including `+driver` schemes with template-aware `authority` parsing that ignores `${env:X}` / `{{...}}` placeholders containing `:` and `@` inside paths/query strings after `host:port`) with line numbers and redacted previews (database URLs show only the scheme). `pyproject.toml` is read with a bundled TOML parser. The check fails when the file does not parse (including duplicate keys), when `project`, `tool` or `tool.poetry` is not a table, when a declared `name` or `version` is not a non-empty string, or when `[project]` and `[tool.poetry]` declare different versions.
- `list_worktrees`: Parses `git worktree list --porcelain` into structured JSON for multi-agent isolation.
- `plan_release_tag`: Confirms SemVer tag alignment with `package.json` or `pyproject.toml`, verifies the tag does not already exist in Git, and checks working-tree cleanliness before tagging.

## Quick Start

### CLI

```bash
node bin/repo-release-guard.cjs audit . --json
node bin/repo-release-guard.cjs worktrees . --json
node bin/repo-release-guard.cjs plan-tag . v1.2.3 --json
```

### MCP Server (`stdio`)

```bash
node bin/mcp-server.cjs
```

Or install via [`mcp-client-installer`](https://github.com/deusbr/mcp-client-installer) for Claude Code / Claude Desktop / Cursor / Codex / Gemini CLI.

## License

MIT — see [`LICENSE`](LICENSE).

Bundles [smol-toml](https://github.com/squirrelchat/smol-toml) (BSD-3-Clause) under [`lib/vendor/`](lib/vendor/README.md); there is nothing to install.
