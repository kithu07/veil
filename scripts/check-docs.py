"""Runs every ```python and ```js block in the documentation, and checks every relative link.

Each block is a complete program, run in its own empty directory. A block preceded by <!-- not run: reason --> is skipped
and listed. JavaScript blocks run inside node_modules' reach so "@governance-os/core" resolves.
"""
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGES = [ROOT / "README.md", ROOT / "CONTRIBUTING.md", *sorted((ROOT / "docs").rglob("*.md")), *sorted((ROOT / "packages").glob("*/README.md"))]
jobs, skipped, problems = [], [], []
for page in PAGES:
    text = page.read_text("utf-8")
    label = page.relative_to(ROOT)
    for link in re.findall(r"\]\((?!https?:|#|mailto:)([^)#\s]+)", re.sub(r"```.*?```", "", text, flags=re.S)):
        if not (page.parent / link).exists():
            problems.append(f"{label}: broken link {link}")
    for m in re.finditer(r"(<!-- not run: (.*?) -->\s*)?```(python|js)\n(.*?)```", text, re.S):
        where = f"{label}:{text[:m.start(4)].count(chr(10))}"
        (skipped if m[1] else jobs).append((where, m[3], m[4]) if not m[1] else f"{where} ({m[2]})")
work = Path(tempfile.mkdtemp(prefix=".docs-", dir=ROOT))


def run(job):
    where, lang, code = job
    folder = Path(tempfile.mkdtemp(dir=work))
    file = folder / ("block.py" if lang == "python" else "block.mjs")
    file.write_text(code)
    try:
        out = subprocess.run([sys.executable if lang == "python" else "node", str(file)], cwd=folder, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        return None if out.returncode == 0 else f"{where}: exit {out.returncode}\n{out.stderr[-900:]}"
    except subprocess.TimeoutExpired:
        return f"{where}: timed out"


try:
    with ThreadPoolExecutor(6) as pool:
        problems += [r for r in pool.map(run, jobs) if r]
finally:
    shutil.rmtree(work)
print(f"{len(jobs)} code blocks run, {len(skipped)} skipped, {len(PAGES)} pages checked")
for s in skipped:
    print("  not run:", s)
if problems:
    sys.exit("\n".join(problems))
