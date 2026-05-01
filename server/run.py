import argparse

from phishing_server.app_factory import create_app
from phishing_server.utils.logger import get_logger


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run SafeMsg phishing server.")
    parser.add_argument(
        "--http",
        action="store_true",
        help="Disable HTTPS and run plain HTTP (dev only).",
    )
    parser.add_argument(
        "--debug",
        dest="debug",
        action="store_true",
        help="Enable Flask debug mode (dev only).",
    )
    parser.set_defaults(debug=False)
    return parser.parse_args()


def main():
    args = _parse_args()
    log = get_logger(__name__)
    host = "0.0.0.0"
    port = 5000
    ssl_context = None if args.http else "adhoc"
    scheme = "http" if args.http else "https"
    log.info("server_starting host=%s port=%s scheme=%s debug=%s", host, port, scheme, args.debug)
    app = create_app()
    # Default: HTTPS for local development with self-signed cert.
    app.run(host=host, port=port, debug=args.debug, ssl_context=ssl_context)


if __name__ == "__main__":
    main()
