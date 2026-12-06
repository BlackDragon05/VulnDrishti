"""CLI helper to seed synthetic local-lab demo records into the database."""

from __future__ import annotations

from app import create_app
from app.services.demo_service import seed_synthetic_demo_data


def main() -> None:
    app = create_app()
    with app.app_context():
        target = seed_synthetic_demo_data()
        print(f"Seeded synthetic demo target #{target.id}: {target.name}")


if __name__ == "__main__":
    main()
