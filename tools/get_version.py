"""Wypisuje APP_VERSION z smarttransftp.py (używane przez build_installer.bat)."""
import os
import re

here = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(here, "..", "smarttransftp.py"), encoding="utf-8").read()
print(re.search(r'^APP_VERSION = "([\d.]+)"', src, re.M).group(1))
