import os
import sys
from pathlib import Path

os.environ["F2BD_NO_AUTOAPP"] = "1"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
