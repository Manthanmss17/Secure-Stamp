"""
station_agent/status.py
Status indicator subsystem (Windows/PC):
- Console ANSI colored banners ([GREEN], [RED], [YELLOW], [CYAN])
"""

import logging

logger = logging.getLogger("station_agent.status")

# ANSI color codes
RESET = "\033[0m"
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"


def status_ok(message: str):
    """Outputs [GREEN] success status."""
    print(f"{BOLD}{GREEN}[GREEN / SUCCESS]{RESET} {message}")


def status_err(message: str):
    """Outputs [RED] error status."""
    print(f"{BOLD}{RED}[RED / REJECTED]{RESET} {message}")


def status_warn(message: str):
    """Outputs [YELLOW] warning status."""
    print(f"{BOLD}{YELLOW}[YELLOW / ALERT]{RESET} {message}")


def status_info(message: str):
    """Outputs [CYAN] informational status."""
    print(f"{BOLD}{CYAN}[INFO]{RESET} {message}")


def cleanup_status():
    """No-op status cleanup hook on process termination."""
    pass


if __name__ == "__main__":
    status_info("SecureStamp Edge Node Status Subsystem: Windows/PC Console Ready")
    status_ok("ANSI status output verified")
