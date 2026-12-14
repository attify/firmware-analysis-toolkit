"""Run FAT's bundled passive joint example from the source checkout."""

from pathlib import Path
import runpy
import sys

if __name__ == "__main__":
    script = Path(__file__).resolve().parents[1] / "crates/fat_cli/assets/simulation/passive_hinge.py"
    sys.path.insert(0, str(script.parent))
    runpy.run_path(str(script), run_name="__main__")
