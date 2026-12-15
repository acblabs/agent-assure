# V1-IO-01 canonical serialization and bounded fixture input

This design covers isolated Sprint 4 development with synthetic fixtures and disposable storage. Start with independent byte fixtures and an independent check of their exact SHA-256 digests. Use the protected RFC 8785 serializer, bounded JSON parser and rooted read primitives. The historical `V1-BASE-05` development design is ADR 0020, identified by `sha256:ceb4d41fc437dd20230a002b30f3883da0494fa1e29d6de73a6ae0f16ff7639a`. This selection defines the subset and finite limits for the isolated work.

## Exact wire format

- Canonical JSONL uses one RFC 8785 I-JSON object followed by exactly one LF byte. Require strict UTF-8 without a BOM, Unicode scalar strings, unique object names, finite numbers and safe integer tokens. Apply the protected canonicalization profile's NFC requirement by rejecting non-NFC strings and names. Verify incoming bytes against the canonical encoding. Reject blank lines, CRLF, missing final LF, whitespace outside the canonical object and a record split between shards.
- The nonempty shard list names `events-00000000.jsonl`, `events-00000001.jsonl` and subsequent files in contiguous zero-based order. Each exact lowercase name occurs once. Count bytes and records and hash exact file bytes including LF. Treat transport order only as storage position.
- The synthetic `manifest.json` is a bounded canonical JSON object with `format` equal to `agent-assure-io-fixture-manifest/1`, `profile` equal to `visibility-only/v1`, an ordered `shards` list and integer `total_bytes` and `total_records` fields. Each shard entry has exactly `name`, `bytes`, `records` and lowercase `sha256` fields. The `sha256` field has the `sha256:<64 lowercase hex digits>` form. Reject unknown or duplicate members. The manifest's presence identifies a claimed complete fixture. A reader reports completeness only after it validates every declared shard, all totals and the exact digests.

## Finite fixture profile

All limits are inclusive and apply simultaneously. Apply a stricter consumed parser or field bound wherever it governs the input.

| Quantity | Maximum |
| --- | ---: |
| Canonical manifest bytes | 65,536 |
| Object bytes excluding LF | 65,536 |
| Exact bytes in one shard including LF | 1,048,576 |
| Exact bytes across all shards including LF | 8,388,608 |
| Shards | 16 |
| Records across all shards | 4,096 |
| JSON container depth | 32 |
| UTF-8 bytes in one decoded string or name | 8,192 |
| JSON values and object names per record | 4,096 |

Validate declared sizes and totals before opening shards, then account for actual bytes and records against the same limits. Use bounded reads and retain at most one shard of raw bytes and one decoded record at a time. Return verification metadata only after the complete read. Treat compressed input and arbitrary cross-shard sorting as outside this fixture format.

## Disposable storage and tests

- Open only declared canonical filenames under the pinned fixture root. Reject missing, substituted or nonregular files and any mismatch in digest, size or count. Preserve exact manifest and shard bytes during read-back.
- Exercise manifest-last visibility through isolated fixtures in disposable storage. A partial file or a shard without a valid complete manifest is inert. A missing referenced shard invalidates the fixture. A reader never treats the remaining files as a smaller complete trace. `visibility-only/v1` covers visible fixture bytes after successful publication. Crash durability and finalized contract publication require their own scoped evidence.
- Cover exact canonical and non-ASCII bytes, both sides of each applicable bound, framing and numeric rejection, duplicate names, missing or substituted shards, partial or interrupted fixture states, and fresh-process read-back. Preserve existing canonical, rooted I/O, privacy and schema checks. Include the exact source, lock and fixture digests with the local result.

The outputs have `authorization_effect=none`. A governed trace manifest, schema export and persisted writer require the selected schema and compatibility identities and any applicable writer acceptance before integration. This isolated result supports the next review of that scope.
