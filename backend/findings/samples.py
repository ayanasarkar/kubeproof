"""Safe sample credentials for the demo. Every one is invented or already dead.

The list is in samples/catalog.json. Entries whose file is missing are skipped,
so the team can add its own expired GKE token without changing code.
"""
import json
from pathlib import Path

FOLDER = Path(__file__).resolve().parent / "samples"


def load():
    try:
        catalog = json.loads((FOLDER / "catalog.json").read_text())
    except (OSError, ValueError):
        return []
    found = []
    for entry in catalog:
        path = (FOLDER / entry["file"]).resolve()
        if path.parent != FOLDER or not path.is_file():
            continue
        found.append({"id": entry["id"], "title": entry["title"], "shows": entry["shows"],
                      "credential": path.read_text().strip()})
    return found
