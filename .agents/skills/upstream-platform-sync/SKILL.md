---
name: upstream-platform-sync
description: >-
  Audit and implement upstream proxy protocol and shareable ruleset updates across
  Mihomo, Stash, sing-box, Surge, dae, and v2rayN/Xray in SubIO v2. Use when the
  user asks to check platform release notes/schemas for new protocols or fields,
  refresh platform baselines, or sync cross-platform codec support.
---

# Upstream Platform Sync Workflow

Follow this runbook when auditing or implementing upstream updates for SubIO v2's
supported platforms.

## 1. Scope Gate (Filter First)

- **In scope**: Proxy node protocols/transports/TLS/multiplex/auth fields and
  platform-official self-contained shareable rulesets (`docs/DEV.md`,
  `docs/support_matrix.md`).
- **Out of scope**: Policy groups, DNS modules/sections, MITM, scripts (`SCRIPT`),
  dependent external rulesets (`RULE-SET`, `DOMAIN-SET`), listeners/inbounds,
  server-only endpoints (`openvpn-server`, `masque-server`), and Surge `external`.
- **Release stability**:
  - Pin `sing-box` to the latest official **stable** tag; record pre-release-only
    types in `tests/fixtures/singbox/schema/type-disposition-v<ver>.json` under
    `future_type_policy.known_after_baseline`.
  - Pin Mihomo to a recorded `dongchengjie/meta-json-schema` commit in
    `tests/fixtures/mihomo/schema/proxies-<short_sha>.json` and `README.md`
    (never commit `vendor/`).
- **Security gate**: Block or gate remote-source local filesystem fields
  (`*_path`, `state-dir`, `planet`, keystore/cert paths) so untrusted remote
  subscriptions cannot reference host files.

## 2. Parallel Read-Only Upstream Audit

Use at most **3 read-only subagents** partitioned by platform family:

1. **Mihomo & Stash**: Compare `vendor/meta-json-schema/src/modules/` (after
   fetching latest commit) and `stash.wiki` / Stash release notes against
   `src/subio_v2/adapters/clash_family/codecs/`.
2. **sing-box**: Compare upstream stable tag outbound/endpoint/TLS/transport/rule
   source specs against `src/subio_v2/adapters/singbox/codecs/` and `rules/`.
3. **Surge, dae & v2rayN/Xray Links**: Compare `manual.nssurge.com`,
   `daeuniverse/dae` (`pkg/node_parser` & routing), and `2dust/v2rayN` (`*Fmt.cs`)
   / `XTLS/Xray-core` share-link specs against `adapters/surge/`, `adapters/links/`,
   and `rules/`.

Rank findings by priority before proposing changes:
- **P0**: Silent semantic loss, invalid target output, or security/downgrade bugs.
- **P1**: Cross-platform protocols, transports (`ws`/`grpc`/`h2`/`httpupgrade`/`xhttp`),
  TLS (`client-fingerprint`, `reality`, `ech`, `pcs`/`pinSHA256`, `vcn`, mTLS), and
  shareable ruleset matchers/options.
- **P2**: Single-platform structured protocols or niche options.

## 3. Staged Implementation & Commit Boundaries

Keep **1-protocol-1-file** in `adapters/*/codecs/` and split commits along
independently reviewable boundaries:

1. **Core IR & Native v2 Schema**:
   - Update `src/subio_v2/core/nodes.py`, `src/subio_v2/protocols/specs.py`, and
     `src/subio_v2/protocols/validators.py`.
   - Regenerate `schemas/subio-node-v2.schema.json`:
     `uv run python -m subio_v2.adapters.subio.schema schemas/subio-node-v2.schema.json`
   - Update `docs/subio_node_format.md`.
2. **Shareable Rulesets**:
   - Update `src/subio_v2/rules/` input codecs, lowering, and output dialects;
     emit structured target errors for unrepresentable options (e.g. `no-resolve`
     on `dae`) instead of dropping them.
3. **Clash-family (Mihomo & Stash)**:
   - Update `adapters/clash_family/codecs/`, `proxies-<sha>.json`, and Stash
     `stash_dialect_fields`.
4. **Surge**:
   - Update `adapters/surge/codecs/`, validation, and node-bound attachments
     (`[Keystore]`, `[WireGuard ...]`, `[Tailscale ...]`).
5. **sing-box**:
   - Update `adapters/singbox/codecs/` and `type-disposition-v<ver>.json`.
6. **Share Links (`dae` & `v2rayn`) & Docs**:
   - Use `LinkCodec` per-target projections (`supported_*_by_target`) and
     `build_target(node, target)` wherever `dae` and `v2rayn` differ.
   - Register baseline factories for any new link protocol in
     `tests/test_subio_v2_capability_invariants.py` (`_base_node_factories`), and
     check existing workflow tests that use newly-supported protocols as
     "unsupported target protocol" fixtures.
   - Sync `docs/support_matrix.md`, `docs/DEV.md`, and `tests/fixtures/*/README.md`.

## 4. Mandatory Verification Per Commit

Run in exact order before every commit:

```bash
uv run ruff check .
uv run subio convert example/config.toml --dry-run
uv run subio convert example/config.singbox-nodes.toml --dry-run
uv run --extra server --extra qr python -m pytest tests/ -q
git diff --check
```
