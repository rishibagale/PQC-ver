"""Optional Gemini API remediation advisor for PQC scanner verdicts & CycloneDX CBOMs."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate CNSA 2.0 / NIST IR 8547 remediation guidance via Gemini API.")
    parser.add_argument("--input", required=True, help="Path to BatchResponse or verdicts JSONL/JSON file")
    parser.add_argument("--model", default="gemini-4-hydrogen", help="Gemini model ID (default: gemini-4-hydrogen)")
    args = parser.parse_args()

    if not os.environ.get("GEMINI_API_KEY"):
        print("Error: GEMINI_API_KEY is not set. Create one in Google AI Studio first.", file=sys.stderr)
        return 2

    try:
        from google import genai
    except ImportError:
        print("Error: google-genai is not installed. Run: pip install -U google-genai", file=sys.stderr)
        return 2

    payload = Path(args.input).read_text(encoding="utf-8", errors="replace").strip()
    # Parse either single JSON document or multi-line JSONL (verdicts.jsonl).
    try:
        parsed = json.loads(payload)
        compact = json.dumps(parsed, separators=(",", ":"))[:30000]
    except json.JSONDecodeError:
        records = []
        for line in payload.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                records.append(json.loads(stripped))
            except json.JSONDecodeError:
                records = []
                break
        compact = json.dumps(records, separators=(",", ":"))[:30000] if records else payload[:30000]

    client = genai.Client()
    prompt = (
        "Act as a senior PQC cybersecurity architect. Analyze these passive TLS scanner verdicts "
        "and CycloneDX CBOM findings against NIST FIPS 203/204, NIST IR 8547 (2030/2035), and "
        "NSA CNSA 2.0 (2027/2030/2033). Produce a concise, prioritized remediation plan focusing on "
        "downgrade risks, HNDL exposure, and deprecated Kyber draft endpoints:\n\n"
        f"{compact}"
    )
    interaction = client.interactions.create(model=args.model, input=prompt)
    print(interaction.output_text or "")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
