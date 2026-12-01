"""Compatibility launcher for the Streamlit dashboard."""
import subprocess
import sys
from pathlib import Path


if __name__ == "__main__":
    dashboard = Path(__file__).parent / "dashboard" / "app.py"
    raise SystemExit(subprocess.call([sys.executable, "-m", "streamlit", "run", str(dashboard)]))
