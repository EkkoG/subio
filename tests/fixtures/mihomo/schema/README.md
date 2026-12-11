# Mihomo schema fixture

- Source: <https://github.com/dongchengjie/meta-json-schema>
- Commit: `304a6687db0d40f3e68780350811fa28afb1ea54`
- Schema entry: `src/modules/config/proxies.json`
- Extracted: 2026-12-11

`proxies-304a668.json` is the offline review snapshot used by normal tests. Tests must
not require the untracked `vendor/meta-json-schema/` checkout. To refresh it, check
out the recorded schema commit, compare the proxy `const` values and the selected
outbound property names, then update the fixture and this provenance record together.

The TLS labels intentionally preserve the schema distinction between `fingerprint`
(server certificate SHA-256) and `client-fingerprint` (TLS client fingerprint).
