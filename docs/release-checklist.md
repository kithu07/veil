# Release checklist

## Before the first public release

- [ ] Confirm that you own the names `governance-os` (PyPI) and `@governance-os` (npm), or rename
- [ ] Set the copyright holder in `LICENSE`, and the repository links in each package
- [ ] Publish a private address for security reports
- [ ] Get an independent security review, and an accessibility audit of the approval prompt
- [ ] Run the suites on Linux and Windows, on every Python version from 3.9 and Node 22 and 24, in continuous integration (none is set up)

## Every release

- [ ] Same version in every `pyproject.toml` and `package.json`, and in both `__version__` / `VERSION`
- [ ] `npm run build`, then all tests in [CONTRIBUTING](../CONTRIBUTING.md)
- [ ] `npm audit`, and a Python dependency audit
- [ ] Both demo commands, and every folder in `examples`
- [ ] Benchmarks: `python benchmarks/bench.py` and `node benchmarks/bench.mjs`
- [ ] Data written by the previous version opens, or is refused with a clear message
- [ ] Build the wheels and npm packages, and install them in an empty project. The wheel must contain the dashboard
- [ ] [Limitations](security/limitations.md) and [implementation report](implementation-report.md) are current
