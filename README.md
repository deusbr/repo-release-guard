# repo-release-guard

[![repo-release-guard MCP server](https://glama.ai/mcp/servers/@deusbr/repo-release-guard/badges/score.svg)](https://glama.ai/mcp/servers/@deusbr/repo-release-guard)

[![CI](https://github.com/deusbr/repo-release-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/deusbr/repo-release-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 18](https://img.shields.io/badge/node-%3E%3D18.0.0-339933?logo=node.js&logoColor=white)](package.json)

Portable AI Skill (`SKILL.md`), CLI, and zero-dependency `stdio` **Model Context Protocol (MCP)** server (supporting both NDJSON and `Content-Length` framing with 2 MB frame limits, connection close on a broken `Content-Length` header, and strict parameter validation) for pre-release repository hygiene audits, `git worktree` inspection, and SemVer readiness checks.

## Tools & Capabilities

- `audit_repo_hygiene`: Verifies `README.md`, `LICENSE`, `.gitignore`, `.github/workflows/*.yml`, and manifest validity (`package.json` or `pyproject.toml`), skips `.git`, `node_modules`, `dist`, `build`, `coverage`, `.next` and real virtualenvs (`.venv`/`venv` containing `pyvenv.cfg`), scans files up to 512 KB, flags committed `.env` files (excluding `.env.example`/`.sample`/`.template`/`.dist`), and scans for accidental credential patterns (Private Keys, GitHub, OpenAI, Anthropic, OpenRouter, Groq, xAI, Stripe, AWS, Google/Gemini, Hugging Face, npm, Slack, Discord webhooks, Bearer headers, and DB URL credentials) with line numbers and redacted previews (database URLs show only the scheme). The `pyproject.toml` check is structural (strings, brackets, statements), not a full TOML validator. A declared `name` or `version` that is not a non-empty string (or a `project` / `tool.poetry` inline table) fails the check.
- `list_worktrees`: Parses `git worktree list --porcelain` into structured JSON for multi-agent isolation.
- `plan_release_tag`: Confirms SemVer tag alignment with `package.json` or `pyproject.toml`, verifies the tag does not already exist in Git, and checks working-tree cleanliness before tagging.

## Quick Start

### CLI

```bash
node bin/repo-release-guard.cjs audit . --json
node bin/repo-release-guard.cjs worktrees . --json
node bin/repo-release-guard.cjs plan-tag . v1.2.1 --json
```

### MCP Server (`stdio`)

```bash
node bin/mcp-server.cjs
```

Or install via [`mcp-client-installer`](https://github.com/deusbr/mcp-client-installer) for Claude Code / Claude Desktop / Cursor / Codex / Gemini CLI.

## License

MIT — see [`LICENSE`](LICENSE).
