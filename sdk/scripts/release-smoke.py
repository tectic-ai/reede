"""Import-and-call smoke test for the installed reede-client wheel.

Run with `python3 -I` from a directory outside the source tree so that only the
installed package can be imported. Usage: release-smoke.py BASE_URL
"""
import importlib.metadata
import sys

import reede_client
from reede_client import ReedeClient

TOKEN = "dry-run-token"
EXPECTED_TASK = "00000000-0000-0000-0000-00000000d1e5"

if "site-packages" not in reede_client.__file__:
    sys.exit(f"reede_client imported from {reede_client.__file__}, not an installed package")

client = ReedeClient(sys.argv[1], lambda: "dry-run-token", allow_local_http=True)
tasks = client.list_tasks(limit=5)
if not tasks or tasks[0].get("task_id") != EXPECTED_TASK:
    sys.exit(f"unexpected list_tasks result: {tasks!r}")
version = importlib.metadata.version("reede-client")
print(f"python smoke ok: reede-client {version} list_tasks returned {len(tasks)} task(s)")
