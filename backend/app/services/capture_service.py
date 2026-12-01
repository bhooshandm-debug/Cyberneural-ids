"""Optional authorized network capture wrapper (honestly reports availability)."""
from __future__ import annotations

import importlib.util
from typing import Any


def get_capture_status() -> dict[str, Any]:
    """Check whether optional Scapy live packet capture is available and active."""
    scapy_installed = importlib.util.find_spec("scapy") is not None
    return {
        "scapy_available": scapy_installed,
        "live_capture_active": False,
        "mode": "Offline Dataset Analysis",
        "note": (
            "Optional Scapy integration available; currently analyzing uploaded network-flow datasets."
            if scapy_installed
            else "Scapy is not installed. System operates in authorized offline dataset analysis mode."
        ),
    }
