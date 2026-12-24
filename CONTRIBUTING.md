# Contributing

## Set up

```bash
python3 -m venv .venv && source .venv/bin/activate
```

```bash
npm install && npm run build
```

```bash
python3 -m pip install -e "./packages/python-core[server,signing,otel,dev]" -e ./packages/python-mcp -e ./packages/python-langchain
```

## Test

```bash
python3 -m pytest packages/python-core && python3 -m pytest packages/python-mcp && python3 -m pytest packages/python-langchain
```

```bash
npm test && npm run typecheck
```

```bash
python3 scripts/check-docs.py && python3 scripts/generate-schemas.py --check
```

## Ground rules

- **Two engines, one behaviour.** Python and TypeScript share the database, keys and event chain. A change to policy, hashing, extraction or verification needs a case in `schemas/conformance`, which both suites run.
- **Shared data** lives in `schemas/shared`. Run `node scripts/sync-shared.mjs` after editing it.
- **Fail closed.** Any new path that can fail before a tool runs must block it, with a test showing the tool was not called.
- **Say what is true.** Do not document an integration without a test against the real library. Update [limitations](docs/security/limitations.md) and the [threat model](docs/security/threat-model.md) with the code.
- **Schema changes** need a new `SCHEMA_VERSION` and a migration.

Report security problems privately to the maintainers, not in a public issue. Set up that contact before the first public release.
