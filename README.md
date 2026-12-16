# Open Writing Provenance Protocol

**Writence certificate profile 1.1.0 · 14 December 2026**

A journal can keep a signed summary and check its signature years later. It needs the original certificate JSON and an independently trusted copy of the publisher's public keys. No account or callback to Writence is required for this check.

This repository specifies the public data format for Diglot and Copyeditor writing certificates. It is a Writence implementation profile. The release number identifies this specification. A patch release such as 1.1.1 updates repository documents only and leaves the profile text, schemas and examples of 1.1.0 unchanged. The signed field `payload.v` identifies the wire version, either 1 or 2.

- Read [Paper 17](https://writence.com/research/open-writing-provenance) for an editorial walkthrough.
- Implement the [verification procedure](SPECIFICATION.md) or use the [JavaScript library and CLI](https://github.com/openauthorship/verify).
- Inspect the JSON Schemas for the [certificate](schemas/certificate.schema.json) and [key directory](schemas/keys.schema.json).
- Compare your implementation with the [canonical byte sequences and hashes](examples/vectors.json).

## Match an exported manuscript

[Paper 18](https://writence.com/research/manuscript-provenance) explains how to check the file received by an editorial office. Profile 1.1 adds a separate [receipt](schemas/receipt.schema.json) without modifying signed certificates. Download the [synthetic PDF and DOCX](examples/manuscript/) and follow [the procedure](SPECIFICATION.md#8-manuscript-receipt). Run it in [Node.js](https://github.com/openauthorship/verify) or [Python](https://github.com/openauthorship/verify-python).

## Try a public example

Clone the two repositories next to each other. Use Node.js 22.18 or later. Installation needs access to the npm registry. Verification reads local files only.

```sh
git clone https://github.com/openauthorship/provenance-spec.git
git clone https://github.com/openauthorship/verify.git
cd verify
npm ci --ignore-scripts --no-audit --no-fund
node bin/verify.js ../provenance-spec/examples/v2.json \
  --keys ../provenance-spec/examples/keys.json \
  --document ../provenance-spec/examples/document.txt
```

Expect `signature_valid`, document `match` and revocation `unknown`. Every key in the examples is synthetic. Use these keys only with the examples.

| Record | Purpose |
| --- | --- |
| [v1](examples/v1.json) | Historical 16-digit key suffix, previous public key, no document hash |
| [v2](examples/v2.json) | Separate certificate key, content digest, coverage, optional checklist, Unicode and extension fields |
| [v2 with revision history](examples/v2-revisions.json) | Primary key, revision summaries without the optional event-chain digest |

The [independent Python check](.github/check_examples.py) validates all three schemas, serializes the payloads using RFC 8785, checks their hashes and verifies the Ed25519 signatures. See [CI](.github/workflows/conformance.yml) for exact dependencies.

## What may a reader conclude?

A valid signature ties the signed fields to the selected public key. An exact document match also ties the supplied bytes to the signed digest. Neither result identifies the person who wrote the document, establishes originality, verifies citations or determines whether assistance complied with a policy. The summary alone cannot reproduce a private edit history. An offline reader cannot establish current revocation status.

Please use synthetic records in public issues. Real certificates may contain identifying information, including a manuscript title, timestamps and checklist notes.

## License

© 2026 Writence. The specification, schemas and examples are available under [CC BY 4.0](LICENSE). For attribution, use “Writence, Open Writing Provenance Protocol, profile 1.1.0, https://github.com/openauthorship/provenance-spec”. Indicate any changes. The two check scripts, [conformance/check.py](conformance/check.py) and [.github/check_examples.py](.github/check_examples.py), are available under [Apache 2.0](LICENSES/Apache-2.0.txt). Each separate verifier has its own license.

## Compare implementations

Run the following from the root of this repository with Python 3.10+, the installed Python CLI and a checkout of the Node.js verifier with dependencies installed. Each command runs eleven synthetic cases, including a one-byte change, a swapped file and a reported revocation. A third-party CLI can use the same arguments and JSON output.

```sh
python3 conformance/check.py node ../verify/bin/verify.js > node-results.json
python3 conformance/check.py writence-verify > python-results.json
diff -u node-results.json python-results.json
```

A successful run ends with no differences. This suite checks these examples only. It cannot certify a deployment or evaluate the quality of editorial decisions.
