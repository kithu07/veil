# Installation

| | Supported | Tested with |
|---|---|---|
| Python | 3.9 or later | 3.9.6 |
| Node | 22.13 or later (uses the built-in `node:sqlite`) | 22.16 |
| React (approval prompt) | 18 or later | 19 |
| LangChain | `langchain-core` 0.3 or later | 0.3.86, with LangGraph 0.6.11 |
| Operating system | macOS and Linux. Windows has not been tested | macOS |

Nothing is on PyPI or npm yet. Run these from the root of this repository.

## Python

```bash
python3 -m venv .venv && source .venv/bin/activate
```

```bash
python3 -m pip install ./packages/python-core
```

The core needs only `pydantic`. Add extras for more:

| Extra | Adds |
|---|---|
| `server` | HTTP API and dashboard (`governance-os serve`) |
| `signing` | Ed25519 signatures on receipts |
| `otel` | OpenTelemetry spans |

```bash
python3 -m pip install "./packages/python-core[server,signing]"
```

Adapters:

```bash
python3 -m pip install ./packages/python-mcp ./packages/python-langchain
```

The dashboard is a static site that must be built before the Python package is installed:

```bash
npm install && npm run build
```

Without it, `governance-os serve` still provides the API and says that the dashboard is missing.

## TypeScript

Build a package file, then install it in your project:

```bash
npm install && npm pack -w @governance-os/core && npm pack -w @governance-os/react-consent-ui
```

```bash
npm install /path/to/governance-os-core-0.1.0.tgz
```

Node prints an `ExperimentalWarning` for `node:sqlite`. It is harmless.

## Check it

```python
from governance_os import Governance, __version__

with Governance(mode="memory") as governance:
    print(__version__, governance.evaluate("email.send").effect)  # ASK: nothing has allowed it yet
```
