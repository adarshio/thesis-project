#!/usr/bin/env bash
# run_metrics.sh — one-shot metrics collection for SecureText hybrids.
#
# Usage:
#   ./run_metrics.sh                 # default: 3 sizes, 40 trials
#   ./run_metrics.sh --trials 200    # more accurate Hellinger
#   ./run_metrics.sh --sizes 100 5000 50000 --trials 100
#
# Prerequisites:
#   - Python 3.8+
#   - pip install -r requirements.txt

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# ---------- sanity: python ----------
if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 not found on PATH" >&2
    exit 1
fi

# ---------- sanity: required files ----------
REQUIRED_FILES=(
    "hybrid_a.py"
    "hybrid_b.py"
    "hdhl.py"
    "TTEA.py"
    "speck.py"
    "simon.py"
    "ttea_utils.py"
    "hdhl_utils.py"
    "collect_metrics.py"
)
for f in "${REQUIRED_FILES[@]}"; do
    if [[ ! -f "$f" ]]; then
        echo "ERROR: missing required file: $f" >&2
        echo "       Run this script from the project root." >&2
        exit 1
    fi
done

# ---------- sanity: python deps ----------
echo "==> Checking dependencies"
python3 - <<'PY'
import sys
missing = []
for mod in ("flask", "psutil", "Crypto"):
    try:
        __import__(mod)
    except ImportError:
        missing.append(mod)
if missing:
    print("ERROR: missing python modules:", ", ".join(missing), file=sys.stderr)
    print("       Run: pip install -r requirements.txt", file=sys.stderr)
    sys.exit(1)
print("  dependencies OK")
PY

# ---------- sanity: each module round-trips ----------
echo "==> Sanity-checking cipher modules"
python3 - <<'PY'
import os, importlib
mods = ["hdhl", "TTEA", "speck", "simon", "hybrid_a", "hybrid_b"]
for name in mods:
    try:
        m = importlib.import_module(name)
    except Exception as e:
        print(f"ERROR: {name} import failed: {e}")
        raise SystemExit(1)
    if name == "speck":
        c = m.SpeckCipher(int.from_bytes(os.urandom(16), "big"))
        pt = int.from_bytes(os.urandom(16), "big")
        assert c.decrypt(c.encrypt(pt)) == pt
    elif name == "simon":
        c = m.SimonCipher(int.from_bytes(os.urandom(16), "big"))
        pt = int.from_bytes(os.urandom(16), "big")
        assert c.decrypt(c.encrypt(pt)) == pt
    elif name == "hdhl":
        c = m.HDHL(os.urandom(16))
        assert c.decrypt(c.encrypt(b"hello")) == b"hello"
    elif name == "TTEA":
        c = m.TTEA(os.urandom(16))
        assert c.decrypt(c.encrypt(b"hello")) == b"hello"
    elif name == "hybrid_a":
        c = m.ParallelHybridCipher(
            os.urandom(32), os.urandom(16), os.urandom(16), os.urandom(16))
        assert c.decrypt(c.encrypt("hi")) == "hi"
        c.close()
    elif name == "hybrid_b":
        c = m.ParallelHybridCipher(
            os.urandom(32), os.urandom(16), os.urandom(16), os.urandom(16))
        assert c.decrypt(c.encrypt("hi")) == "hi"
        c.close()
    print(f"  {name}: OK")
PY

# ---------- run ----------
echo "==> Running metrics collection (this can take a few minutes)"
python3 collect_metrics.py "$@"

# ---------- summary ----------
echo
echo "==> Results written to:"
ls -lh results/ 2>/dev/null || true

echo
echo "==> CSV preview (first 20 lines):"
head -n 20 results/metrics.csv 2>/dev/null || true

echo
echo "==> Report preview (first 60 lines):"
head -n 60 results/metrics_report.txt 2>/dev/null || true

echo
echo "Full CSV    : results/metrics.csv"
echo "Full report : results/metrics_report.txt"