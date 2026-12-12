import os
import subprocess
import sys
from pathlib import Path


def test_cli():
    bash = "bash"
    if sys.platform == "win32":
        # Use Git Bash instead of the Windows Subsystem for Linux launcher.
        bash = Path(os.environ["ProgramFiles"]) / "Git" / "bin" / "bash.exe"

    subprocess.run([bash, "test_cli.sh", sys.executable], cwd=Path(__file__).parent, check=True)
