"""Export the OpenAPI 3.1 schema to JSON for RapidAPI Gateway import without enabling /docs in prod."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Export Perimeter & Reliability API OpenAPI schema.")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=ROOT / "openapi.json",
        help="Destination path for the generated OpenAPI JSON file.",
    )
    args = parser.parse_args()

    settings = Settings(
        app_env="staging",
        rapidapi_proxy_secret="placeholder-export-secret-16chars",
        allow_dev_bypass=False,
        enable_docs=True,
        redis_url=None,
    )
    app = create_app(settings=settings, configure_app_logging=False)
    schema = app.openapi()

    args.output.write_text(json.dumps(schema, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"Wrote OpenAPI schema ({len(schema.get('paths', {}))} paths) to {args.output}")


if __name__ == "__main__":
    main()
