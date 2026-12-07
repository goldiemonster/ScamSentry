"""Local operator provisioning via a trusted terminal; no HTTP enrollment shortcut."""
import argparse
import os

from app.security import Store
from .identity import Identity


def main():
    parser = argparse.ArgumentParser(description="Provision an independent local synthetic credential")
    parser.add_argument("account", help="Synthetic contact address displayed in the application's trusted contacts panel")
    parser.add_argument("--lifetime-days", type=int, choices=range(1, 8),
                        help="Set an explicit synthetic account lifetime at provisioning")
    args = parser.parse_args()
    store = Store(os.environ.get("SCAMSENTRY_DB", ".local/scamsentry.sqlite3"))
    print(Identity(store).provision(args.account, lifetime_days=args.lifetime_days))


if __name__ == "__main__":
    main()
