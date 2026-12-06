#!/usr/bin/env python3
"""Start the ISO 27001 basic check collection server.

    python run_server.py                       # http://127.0.0.1:8080 (local trial)
    python run_server.py --host 0.0.0.0 --port 8443 --cert server.crt --key server.key
    python run_server.py --set-password        # change the administrator password
    python run_server.py --rotate-token        # issue a new client enrollment token

Requires Python 3.10 or later; no third-party packages.
"""

from __future__ import annotations

import argparse
import getpass
import logging
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from isoserver.app import Application, create_server  # noqa: E402
from isoserver.config import load_or_create  # noqa: E402
from isoserver.db import Database  # noqa: E402
from isoserver.scoring import Catalog  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--data-dir", type=Path, default=HERE / "data", help="where the database and configuration live")
    parser.add_argument("--cert", default="", help="TLS certificate (PEM); enables HTTPS")
    parser.add_argument("--key", default="", help="TLS private key (PEM)")
    parser.add_argument("--public-url", default="", help="address clients use, e.g. https://check.example.com "
                                                         "(needed behind a reverse proxy)")
    parser.add_argument("--catalog", type=Path, default=HERE.parent / "catalog" / "checks.json")
    parser.add_argument("--client-dir", type=Path, default=HERE.parent / "client")
    parser.add_argument("--set-password", action="store_true", help="set the administrator password and exit")
    parser.add_argument("--rotate-token", action="store_true", help="issue a new enrollment token and exit")
    arguments = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    config, initial_password = load_or_create(arguments.data_dir)

    if arguments.set_password:
        password = getpass.getpass("New administrator password: ")
        if len(password) < 10:
            print("The password must be at least 10 characters long.", file=sys.stderr)
            return 1
        if password != getpass.getpass("Repeat the password: "):
            print("The passwords do not match.", file=sys.stderr)
            return 1
        config.set_password(password)
        print("Administrator password changed.")
        return 0
    if arguments.rotate_token:
        config.rotate_token()
        print("New enrollment token issued. Download the client package again from the Deploy page and redistribute it.")
        return 0

    catalog = Catalog.load(arguments.catalog)
    database = Database(arguments.data_dir / "results.sqlite3")
    app = Application(config, database, catalog, catalog_path=arguments.catalog, client_dir=arguments.client_dir,
                      public_url=arguments.public_url, tls=bool(arguments.cert))
    server = create_server(app, arguments.host, arguments.port, cert=arguments.cert, key=arguments.key)

    scheme = "https" if arguments.cert else "http"
    print(f"Listening on {scheme}://{arguments.host}:{server.server_address[1]}  (catalog {catalog.version}, "
          f"{len(catalog.items)} checks)")
    if initial_password:
        print("\nFirst run - administrator account created. This password is shown only once:")
        print(f"    user: {config.admin_user}\n    password: {initial_password}\n")
    if not arguments.cert and not arguments.public_url.startswith("https://"):
        print("WARNING: plain HTTP. Use --cert/--key (or an HTTPS reverse proxy with --public-url) before real use.")
    sys.stdout.flush()  # so the first-run password is visible even when output goes to a file
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
