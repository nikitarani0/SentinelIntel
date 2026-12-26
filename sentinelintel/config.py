import os
from pathlib import Path
from dotenv import load_dotenv
load_dotenv()
DB_PATH = Path(os.getenv("SENTINELINTEL_DB", "data/sentinelintel.db"))
USER_AGENT = os.getenv("SENTINELINTEL_USER_AGENT", "SentinelIntel-Portfolio/0.1")
HTTP_TIMEOUT = float(os.getenv("SENTINELINTEL_HTTP_TIMEOUT", "15"))
URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY", "")
