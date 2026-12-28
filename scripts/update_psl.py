"""Download the official Public Suffix List and keep only the ICANN section for offline use."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx

PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
ICANN_START = "// ===BEGIN ICANN DOMAINS==="
ICANN_END = "// ===END ICANN DOMAINS==="
TARGET = Path(__file__).resolve().parent.parent / "app" / "data" / "public_suffix_list.dat"


def main() -> int:
    with httpx.Client(trust_env=False, timeout=20.0, follow_redirects=True) as client:
        resp = client.get(PSL_URL)
        resp.raise_for_status()
        lines = resp.text.splitlines()

    in_icann = False
    kept: list[str] = [
        "// Perimeter & Reliability API - Public Suffix List snapshot (ICANN section only).",
        f"// Updated: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"// Source: {PSL_URL} (Mozilla Public License 2.0)",
    ]
    for raw in lines:
        stripped = raw.strip()
        if stripped == ICANN_START:
            in_icann = True
            continue
        if stripped == ICANN_END:
            break
        if in_icann and stripped and not stripped.startswith("//"):
            kept.append(stripped)

    if len(kept) < 50:
        print("Unexpectedly small ICANN section; aborting write.", file=sys.stderr)
        return 1

    TARGET.write_text("\n".join(kept) + "\n", encoding="utf-8")
    print(f"Wrote {len(kept) - 3} ICANN rules to {TARGET}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
