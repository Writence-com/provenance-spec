# Copyright 2026 Writence
# SPDX-License-Identifier: Apache-2.0
"""Run a compatible CLI on synthetic records only. Uses Python 3.10+ standard library."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile

E = Path(__file__).resolve().parents[1] / "examples"
M = E / "manuscript"


def main(cli):
    if not cli:
        raise SystemExit(
            "Pass the verifier command, for example python check.py node ../verify/bin/verify.js"
        )
    with tempfile.TemporaryDirectory() as output:
        changed = Path(output) / "changed.pdf"
        data = bytearray((M / "manuscript.pdf").read_bytes())
        data[len(data) // 2] ^= 1
        changed.write_bytes(data)
        altered = Path(output) / "altered.json"
        fake = json.loads((M / "pdf.receipt.json").read_bytes())
        fake["payload"]["sha256"] = "0" * 64
        altered.write_text(json.dumps(fake), encoding="utf-8")
        revoked = Path(output) / "reported.json"
        cert = json.loads((E / "v2.json").read_bytes())
        cert["revokedAt"] = cert["issuedAt"]
        revoked.write_text(json.dumps(cert), encoding="utf-8")
        checks = []

        def run(expected, *args, record=E / "v2.json", keys=M / "keys.json"):
            proc = subprocess.run(
                [*cli, record, "--keys", keys, *args], capture_output=True, timeout=30
            )
            code = 0 if expected in {"file_match", "signature_valid"} else 1
            if proc.returncode != code:
                raise SystemExit(
                    f"{expected} expected exit {code}, received {proc.returncode}"
                )
            obj = json.loads(proc.stdout)
            if obj["status"] != expected:
                raise SystemExit(f"expected {expected}, received {obj['status']}")
            if expected in ("file_match", "file_mismatch"):
                if (
                    obj["signature"],
                    obj["receipt"],
                    obj["file"],
                    obj["revocation"],
                ) != ("valid", "valid", expected[5:], "unknown"):
                    raise SystemExit(f"Inconsistent findings for {expected}")
            checks.append(obj)

        for fmt in ["pdf", "docx"]:
            run(
                "file_match",
                "--receipt",
                M / f"{fmt}.receipt.json",
                "--file",
                M / f"manuscript.{fmt}",
            )
        pair = ["--receipt", M / "pdf.receipt.json", "--file", M / "manuscript.pdf"]
        run("file_mismatch", *pair[:-1], changed)
        run("file_mismatch", *pair[:-1], M / "manuscript.docx")
        run("receipt_mismatch", *pair, record=E / "v2-revisions.json")
        run("invalid_receipt_signature", "--receipt", altered, *pair[2:])
        run("unknown_receipt_key", *pair, keys=E / "keys.json")
        run("reported_revoked", *pair, record=revoked)
        run("signature_valid", "--document", E / "document.txt")
        run(
            "document_hash_missing",
            "--document",
            E / "document.txt",
            record=E / "v1.json",
        )
        run("document_mismatch", "--document", M / "manuscript.pdf")
        print(json.dumps(checks, indent=2, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
