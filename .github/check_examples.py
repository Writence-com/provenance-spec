"""Independent check of the public vectors. Run from the repository root."""
import base64
import hashlib
import json
from pathlib import Path

import rfc8785
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from jsonschema import Draft202012Validator

examples = Path("examples")


def schema(name):
    value = json.loads(Path("schemas", name + ".schema.json").read_bytes())
    Draft202012Validator.check_schema(value)
    return Draft202012Validator(value)


keys = json.loads((examples / "keys.json").read_bytes())
schema("keys").validate(keys)
entries = [keys, *keys["certificateKeys"], *keys["previousKeys"]]
validator = schema("certificate")
manifest = json.loads((examples / "vectors.json").read_bytes())
assert {v["file"] for v in manifest} == {"v1.json", "v2.json", "v2-revisions.json"}
for vector in manifest:
    record = json.loads((examples / vector["file"]).read_bytes())
    validator.validate(record)
    payload = record["payload"]
    for field in ("certificateId", "issuedAt", "signingKeyId"):
        assert record[field] == payload[field]
    message = rfc8785.dumps(payload)
    assert message == (examples / vector["canonical"]).read_bytes()
    assert hashlib.sha256(message).hexdigest() == vector["sha256"]
    if "contentHash" in payload:
        document = (examples / "document.txt").read_bytes()
        assert hashlib.sha256(document).hexdigest() == payload["contentHash"]
    [entry] = [e for e in entries if e["keyId"].startswith(payload["signingKeyId"])]
    if "validUntil" in entry:
        assert payload["issuedAt"] < entry["validUntil"]
    key = load_pem_public_key(entry["pem"].encode("ascii"))
    key.verify(base64.urlsafe_b64decode(record["signature"] + "=="), message)
    print(vector["file"], vector["sha256"], "OK")
