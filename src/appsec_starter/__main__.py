"""Command line entry point for the zero-dependency demo server."""

from __future__ import annotations

import argparse
import json
import os

from .app import make_demo_server
from .config import SecurityConfig
from .http_server import make_http_server


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run the Python AppSec Starter demo server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument(
        "--server",
        choices=("wsgiref", "http.server"),
        default="wsgiref",
        help="stdlib server implementation to use",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="load the configuration from the environment, print a secret-free JSON snapshot and exit",
    )
    args = parser.parse_args(argv)
    if args.check_config:
        code, report = check_config()
        if code:
            parser.exit(code, report)  # argparse writes the message to stderr
        print(report, end="")
        return 0
    config = SecurityConfig.from_env()
    if args.server == "http.server":
        server = make_http_server(args.host, args.port, config)
    else:
        server = make_demo_server(args.host, args.port, config)
    print("python-appsec-starter listening on {}:{} using {}".format(args.host, args.port, args.server))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


# Variables that SecurityConfig.from_env() fills with an ephemeral random value outside production.
_EPHEMERAL_ENV_VARS = ("APPSEC_SESSION_SECRET", "APPSEC_CSRF_SECRET")


def check_config(env=None):
    """Validate SecurityConfig.from_env() without starting a server or exposing secret values.

    Returns ``(exit_code, text)``: ``(0, JSON snapshot)`` on success, ``(1, error line)`` otherwise.
    """

    try:
        config = SecurityConfig.from_env(env)
    except ValueError as exc:
        # SecurityConfig raises fixed messages that name the variable, never its value.
        return 1, "configuration error: {}\n".format(exc)
    snapshot = config.safe_snapshot()
    # Report which variables were unset (and so generated), from the environment itself: only the
    # variable names are listed, never anything read from the config object's secret fields.
    source = os.environ if env is None else env
    snapshot["ephemeralVariables"] = [name for name in _EPHEMERAL_ENV_VARS if not source.get(name)]
    return 0, json.dumps(snapshot, indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
