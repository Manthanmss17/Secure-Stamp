"""
edge_node/status.py
Status indicator subsystem:
- Console ANSI colored banners ([GREEN], [RED], [YELLOW], [CYAN])
- Lazy-imported RPi.GPIO for Raspberry Pi deployment (Pin 17 Green, Pin 27 Red)
- PC-safe: no-op when RPi.GPIO is unavailable.
"""

import sys
import logging

logger = logging.getLogger("edge_node.status")

# ANSI color codes
RESET = "\033[0m"
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"

# RPi.GPIO lazy initialization
_GPIO_AVAILABLE = False
_PIN_GREEN = 17
_PIN_RED = 27

try:
    import RPi.GPIO as GPIO  # type: ignore
    GPIO.setmode(GPIO.BCM)
    GPIO.setwarnings(False)
    GPIO.setup(_PIN_GREEN, GPIO.OUT, initial=GPIO.LOW)
    GPIO.setup(_PIN_RED, GPIO.OUT, initial=GPIO.LOW)
    _GPIO_AVAILABLE = True
    logger.info("RPi.GPIO hardware status indicators enabled (Pins %d, %d)", _PIN_GREEN, _PIN_RED)
except Exception:
    _GPIO_AVAILABLE = False


def set_hardware_led(green: bool = False, red: bool = False):
    """Controls physical GPIO LEDs on Raspberry Pi if present."""
    if not _GPIO_AVAILABLE:
        return
    try:
        import RPi.GPIO as GPIO
        GPIO.output(_PIN_GREEN, GPIO.HIGH if green else GPIO.LOW)
        GPIO.output(_PIN_RED, GPIO.HIGH if red else GPIO.LOW)
    except Exception as e:
        logger.debug("GPIO set error: %s", e)


def status_ok(message: str):
    """Outputs [GREEN] success status and energizes Green LED."""
    set_hardware_led(green=True, red=False)
    print(f"{BOLD}{GREEN}[GREEN / SUCCESS]{RESET} {message}")


def status_err(message: str):
    """Outputs [RED] error status and energizes Red LED."""
    set_hardware_led(green=False, red=True)
    print(f"{BOLD}{RED}[RED / REJECTED]{RESET} {message}")


def status_warn(message: str):
    """Outputs [YELLOW] warning status."""
    print(f"{BOLD}{YELLOW}[YELLOW / ALERT]{RESET} {message}")


def status_info(message: str):
    """Outputs [CYAN] informational status."""
    print(f"{BOLD}{CYAN}[INFO]{RESET} {message}")


def cleanup_status():
    """Cleans up GPIO pins on process termination."""
    if _GPIO_AVAILABLE:
        try:
            import RPi.GPIO as GPIO
            GPIO.cleanup()
        except Exception:
            pass
