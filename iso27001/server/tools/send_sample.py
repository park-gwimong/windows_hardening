#!/usr/bin/env python3
"""Send made-up check results to a running server, to try the real collection path without Windows PCs.

    python tools/send_sample.py --url http://127.0.0.1:8080 --token <enrollment token> --count 12

The PCs, names and results are invented sample data stored in the server's real database; delete them
from the PC pages afterwards. To only look around, `python run_server.py --demo` needs no token and
keeps nothing.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SERVER_DIR))

from isoserver.sample import sample_documents  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--token", required=True)
    parser.add_argument("--count", type=int, default=12)
    parser.add_argument("--seed", type=int, default=27001)
    arguments = parser.parse_args()

    catalog = SERVER_DIR.parent / "catalog" / "checks.json"
    for document in sample_documents(catalog, arguments.count, arguments.seed):
        request = urllib.request.Request(
            arguments.url.rstrip("/") + "/api/v1/submissions", data=json.dumps(document).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8", "Authorization": "Bearer " + arguments.token},
        )
        with urllib.request.urlopen(request, timeout=15) as response:
            answer = json.loads(response.read())
        print(f'{document["device"]["hostname"]}: {answer["status"]} grade={answer["grade"]} score={answer["score"]}')


if __name__ == "__main__":
    main()
