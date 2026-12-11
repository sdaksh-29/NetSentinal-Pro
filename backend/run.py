"""
NetSentinel Pro — backend launcher.

    python run.py

Reads NETSENTINEL_HOST / NETSENTINEL_PORT (default 127.0.0.1:8000, localhost
only) from the environment or the .env file.
"""

import sys

import uvicorn

from app.config import load_settings


def main() -> int:
    settings = load_settings()
    print(f"NetSentinel Pro backend v{settings.version} -> http://{settings.host}:{settings.port}  (API docs: /docs)")
    if settings.host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: the backend is not bound to localhost; other computers may be able to reach it.")
    uvicorn.run("app.main:app", host=settings.host, port=settings.port, log_level=settings.log_level.lower(), reload=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
