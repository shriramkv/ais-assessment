"""Single entry point. Creates .venv on first use, then runs the chosen command.

python3 run.py         exploit, fix verification and posture scoring; writes outputs/
python3 run.py test    test suite
python3 run.py serve   keep the fixed stack running on 127.0.0.1:8100-8104
python3 run.py score   posture scorer only
"""
import os
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"
PYTHON = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
STAMP = VENV / "requirements.stamp"

COMMANDS = {
    "demo": ["-m", "ais.demo"],
    "test": ["-m", "pytest", "-q"],
    "serve": ["-m", "ais.serve"],
    "score": ["-m", "ais.posture"],
}


def ensure_venv() -> None:
    wanted = (ROOT / "requirements.txt").read_text()
    if STAMP.exists() and STAMP.read_text() == wanted:
        return
    print("Installing pinned dependencies into .venv (first run only)...", flush=True)
    venv.create(VENV, with_pip=True)
    subprocess.check_call([str(PYTHON), "-m", "pip", "install", "-q",
                           "--disable-pip-version-check", "-r", "requirements.txt"], cwd=ROOT)
    STAMP.write_text(wanted)


if __name__ == "__main__":
    if sys.version_info < (3, 11):
        sys.exit("Python 3.11 or newer is required")
    name = sys.argv[1] if len(sys.argv) > 1 else "demo"
    if name not in COMMANDS:
        sys.exit(__doc__)
    ensure_venv()
    sys.exit(subprocess.call([str(PYTHON), *COMMANDS[name], *sys.argv[2:]], cwd=ROOT))
