"""Keep native test fixtures off macOS symlinks and Windows 8.3 aliases."""
import os
from pathlib import Path
import tempfile

if __name__ == "__main__":
    root = Path(tempfile.mkdtemp(prefix="qs-", dir=os.environ["RUNNER_TEMP"])).resolve(strict=True)
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
        for name in ("TMPDIR", "TMP", "TEMP"):
            print(f"{name}={root}", file=env)
