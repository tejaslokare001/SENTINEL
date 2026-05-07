"""
SENTINEL — Centralized Logger
"""

import os
import datetime
from colorama import Fore, Style, init
init(autoreset=True)

LOG_FILE = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "logs", "sentinel.log"
)
os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

COLORS = {
    "INFO":    Fore.CYAN,
    "SUCCESS": Fore.GREEN,
    "WARN":    Fore.YELLOW,
    "ERROR":   Fore.RED,
    "ALERT":   Fore.RED + Style.BRIGHT,
    "RED":     Fore.RED,
    "BLUE":    Fore.BLUE + Style.BRIGHT,
}

def log(msg, level="INFO", module="SENTINEL"):
    ts    = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    color = COLORS.get(level, Fore.WHITE)
    line  = f"[{ts}] [{level}] [{module}] {msg}"
    print(f"{color}{line}{Style.RESET_ALL}")
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")
