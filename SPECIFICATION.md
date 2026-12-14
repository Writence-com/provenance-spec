# Open Writing Provenance Protocol

**Certificate profile 1.1.0 · Writence · 14 December 2026**

## 1. Scope

This document specifies the bytes covered by the certificate signature, the issuer's public key directory and a procedure for reading archived certificates. A conforming implementation can work without a Writence account. The profile does not specify how an issuer assigns a score, how events are captured or how an institution evaluates a submission.

The words **MUST**, **SHOULD** and **MAY** express requirements, recommendations and options within this profile. The [certificate schema](schemas/certificate.schema.json) and [key schema](schemas/keys.schema.json) use [JSON Schema 2020-12](https://json-schema.org/draft/2020-12). Both structural checks and the procedural checks below are required.

## 2. Inputs and trust

Obtain two original JSON files separately. The certificate is untrusted input. The reader chooses a trusted directory of public keys through an independent channel. A key, link or verification result supplied by the certificate holder cannot establish trust on its own.

For Diglot, the public read route is `https://api.diglot.ai/v1/certificates/{certificateId}`. Use the exact ID received from the author. Independently obtain the [Diglot public key directory](https://diglot.ai/.well-known/diglot-pubkey.json) through an approved channel. Readers SHOULD archive the directory, where and when they retrieved it, and its digest separately. A digest only helps if its own provenance is known. Local verification MUST NOT make requests to URLs found in the record.

Each input MAY be the bare object or an API response whose `data` member contains that object. Unwrap once. Reject a wrapper that also presents a competing top-level `payload` (certificate) or `keyId` (directory). Validate the resulting objects against the two schemas. An unsigned demonstration record with `isSample: true` MUST NOT be accepted as a signed certificate.

Use UTF-8 JSON without a byte order mark. Reject duplicate object names after unescaping, unpaired surrogates, non-finite numeric values and integers outside the safe range ±(2^53 − 1). JSON numbers use binary64 semantics. The reference reader limits each JSON input to 1 MiB and 64 nested containers. Implementations MAY enforce lower resource limits with a clear error.

## 3. What is signed

| Location | Role |
| --- | --- |
| `payload` | Complete signed JSON object, including extensions and all nested fields |
| `signature` | 64 Ed25519 signature bytes encoded as unpadded base64url |
| Outer `certificateId`, `issuedAt`, `signingKeyId` | Routing copies. Each MUST equal the corresponding signed string exactly |
| Outer `revokedAt`, `revokedReason`, `isSample`, `signatureValid`, `publicKeyId`, transport metadata | Unsigned. A positive server flag cannot replace a local signature check |

Use UTC timestamps in the exact form `YYYY-MM-DDTHH:mm:ss.sssZ`. Validate the calendar date and time by round trip. Leap seconds are outside this profile.

### Version 1 and version 2

Common fields include the document identifier and title, time of issue, time range of observations, summaries of the recorded activity, the issuer's assessment, editing surfaces, disclaimer, signing key identifier and two informational URLs. Preserve all fields exactly. In particular, keep the assessment's list of surfaces and the top-level list as received.

- **v1** contains `emailHash`, a historical SHA-256 email digest. It may lack a document digest. Treat even a hashed identifier as potentially linkable.
- **v2** replaces that digest with `verifiedEmailDomain` and `authorDisplayName`. A blank domain and null name are permitted. It also carries `preexistingChars`, `recordedChars` and `historyIncomplete`. These fields describe reported coverage. Their values do not prove a complete record.
- **Both** permit optional document, checklist and integrity fields as defined by the schema. Missing values are unknown. Readers MUST NOT insert default values, strip unknown members or convert null to an empty string. Reject unsupported wire versions.

### Reading a summary

| Signed block | Interpretation |
| --- | --- |
| `period` | First and last edit times reported by the issuer |
| `metrics` | Event, session and character counts, durations in milliseconds, paste and assistance summaries. A null median means unavailable |
| `signals` | Descriptive measurements or legacy fields. Citation-tool activity cannot establish that a source supports a claim |
| `verdict` | Issuer's score, tier, reason messages and surface limits. This is separate from the verifier's signature result |
| `checklist` | Optional appendix. An item marked `attested` reports a declaration. Both item types are covered by the signature |
| `integrity` | Optional commitment to an event history, with coverage counts. The digest alone cannot verify the underlying events |
| `contentHash` | Optional lowercase SHA-256 digest of the exact UTF-8 bytes of the issuer's stored document body |
| `contentLength` | Optional length of that source string in UTF-16 code units. Never substitute length for digest comparison |

Revision-only summaries can carry zero input counters because the source supplies no individual input observations. Interpret zero in light of the source. Never infer absence of assistance from missing measurements.

## 4. Canonical message

Serialize the complete `payload` using the following rules, consistent with [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) for the input subset above.

1. For objects, sort decoded member names lexicographically by unsigned UTF-16 code units, recursively. Emit names in this order even when they look like integers. For example, `"10"` precedes `"2"`.
2. Preserve array order. Emit JSON punctuation without extra whitespace. Keep explicit nulls.
3. Use ECMAScript JSON string escaping and number serialization. Preserve Unicode code points without normalization. Serialize negative zero as `0`.
4. Encode the result as UTF-8, without BOM or trailing newline. This byte sequence is the message. Do not hash it before calling Ed25519 verification.

The SHA-256 values in [the vector manifest](examples/vectors.json) are for comparing implementations. They do not participate in signature verification.

## 5. Selecting a key

The directory declares `algorithm: "ed25519"`. Its top-level key, `certificateKeys[]` and `previousKeys[]` are candidates. Each entry supplies a public key in PEM SubjectPublicKeyInfo form. Decode an Ed25519 SPKI under [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410). The top-level JWK is optional metadata. This profile uses the PEM as the single source for verification.

1. Remove the PEM header, footer and line breaks. The body MUST be canonical standard base64 of the DER SPKI. Hash the **ASCII base64 body**, including any padding, using SHA-256.
2. The full ID is `dgl-` plus the first 32 lowercase hexadecimal digits of this hash. The legacy form keeps the first 16 digits. Validate each directory label against the derived ID. Reject duplicate full IDs, malformed entries and ambiguous matches.
3. Select exactly one full ID matching the **signed** `signingKeyId`. Allow a prefix only for the defined 16-digit legacy form. If none matches, report an unknown key. The identifier serves only as a lookup hint.
4. Only previous keys carry `validUntil`. Check the **signed** issue time strictly before that UTC instant. Equality fails. The check compares a signed assertion with a directory boundary. It cannot establish an independently witnessed signing time.

## 6. Signature, document and status

Decode the signature using canonical unpadded [base64url](https://www.rfc-editor.org/rfc/rfc4648#section-5). Require exactly 64 bytes and check that re-encoding gives the original string. Use pure [Ed25519](https://www.rfc-editor.org/rfc/rfc8032) over the message in §4 and the public key in §5. Report signature failure independently of the issuer's verdict.

When the reader supplies a document, hash the exact body bytes with SHA-256 and compare with the signed `contentHash`. Report a missing digest separately from a mismatch. Preserve whitespace, line endings and encoding. A rendered PDF, Word export or plain-text extraction can differ from the stored representation.

Report a non-null `revokedAt` as an unsigned report of revocation. Absence, null or a previously downloaded response leaves current status **unknown**. Obtain fresh issuer information separately for decisions requiring current status. An unavailable record cannot resolve that question.

A clean offline result requires a matching signature, an eligible key, no reported revocation, and a matching digest whenever the caller requested a document comparison. It does not certify human authorship, identity, originality, accuracy of a claim, complete capture or policy compliance.

## 7. Interoperability and privacy

Reproduce the exact canonical files and hashes in [examples](examples/). The example keys have no authority over real submissions. A reader must distinguish malformed data, unsupported versions, unknown keys, invalid signatures, key window failures, reported revocation, document mismatches and absent hashes.

An archived certificate can identify a manuscript even when name and domain are hidden. Keep records inside the editorial or institutional channel approved for the work. For a blind review, withhold identifiers and public links from reviewers when required. Never edit a signed field to redact it and present the result as the same signed record.

This release supports optional export receipts. It does not export private event logs, establish independent timestamps or include a signed revocation list.

## 8. Manuscript receipt

Profile 1.1 adds one detached JSON object per rendered file. It leaves v1 and v2 certificates unchanged. A reader that understands only certificates cannot report an export match. See the [schema](schemas/receipt.schema.json) and [fixtures](examples/manuscript/).

### Issuer

1. Require an authenticated owner, an active signed certificate with a body digest, and the same document ID, title and exact stored body digest as at issue. Use the checked body snapshot for rendering. Reject samples and stale revisions. Only the issuer renders the file. A caller-supplied digest or upload cannot establish this relationship.
2. Use the final PDF or DOCX bytes without rewriting them. For each file of 1 through 67,108,864 bytes, set the signed fields below. Sign the canonical receipt payload per §§4–6 with an eligible issuer certificate key. The top-level object contains only this payload and its signature. An issuer MAY use a different key in the same trusted directory after rotation.
3. Return the unchanged certificate, receipt and file. A ZIP is optional transport. No archive name, filename or local revision label is trusted. The issuer MUST NOT include a trust directory as authority for the submission.

| Signed field | Meaning |
| --- | --- |
| `type` | Exact string `writence.manuscript.v1` separating this message from a certificate |
| `certificateId`, `payloadSha256` | Signed certificate identifier and lowercase SHA-256 of the entire canonical certificate payload from §4 |
| `format`, `sha256`, `byteLength` | Issuer-declared `pdf` or `docx`, lowercase SHA-256 and exact length of the raw exported bytes |
| `issuedAt`, `signingKeyId` | Receipt time (at or after certificate issue) and receipt key ID per §§3–5 |

### Reader

1. Verify the certificate per §§2–6. Require a signed body digest. The user must supply both the receipt and file to request an export comparison. Do not silently downgrade an incomplete comparison to a certificate-only check.
2. Parse the receipt as a bare JSON object under the same byte, number and duplicate-name rules. Enforce the closed schema and calendar dates. Independently select the receipt key per §5. Verify the receipt signature over its own canonical payload and check its own key window.
3. Require both the ID and the certificate payload digest to match and reject a receipt issued before the certificate. Compare both file length and SHA-256 with the signed values. Never extract text or repair, resave or decompress the manuscript for this comparison.
4. Distinguish invalid receipts, unknown keys, invalid signatures, ineligible keys, unrelated certificates and differing files. Only a full match qualifies as an export match. Keep the certificate signature result separate. Current revocation stays unknown offline.

A match only links bytes to the issuer's render assertion. Render settings, references and attachments can change independently of the recorded body. The receipt cannot establish visual or semantic equivalence, manuscript order, file safety or author identity. Do not send a potentially identifying bundle to blind reviewers.
