"""Isolated local entry; path derives from installed package, never tool input."""

import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from seafile_coldstore.worker import main

if __name__ == "__main__":
    raise SystemExit(main())
