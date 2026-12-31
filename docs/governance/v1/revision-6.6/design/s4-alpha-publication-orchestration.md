# Sprint 4 alpha publication engineering scope

Proposed for owner review under `maintainer_development` and `NO_INDEPENDENT_REVIEW`. Authorization effect `none`. The owner selects this design and the isolated `V1-DIST-01` batch through the protected merge. [Development procedure](../README.md)

## Exact inputs

| Input | Reviewed binding |
| --- | --- |
| Protected baseline | `aa7e1e8d7b2836b52e1646432bd0cae0226bb05c`, tree `ef800ae8f6e1e4ef46f2a45c52560e6b1ab7fad6` |
| Sprint 4 preview payload | `11e632ab9db313da7487713e5e49f9b6e59fdbb4`, tree `d9193694f8ba391fddc4d832127557ecc8b60c89` |
| Hosted wheel | `agent_assure-1.0.0a4-py3-none-any.whl`, SHA-256 `333809325aab3b612c345d83422f21439daf60c475926df2209116e9dd06a849` |
| Hosted sdist | `agent_assure-1.0.0a4.tar.gz`, SHA-256 `54d6a7552d17110fc82a19ba97e0adc9a37d7eabdc5ecbf3a6f74b888fb3e584` |
| Native qualification | Collector `52896139185/3`, artifact `18353865844`, decision `sha256:34a6a1d9fc95995917c29bf8b88afdf5ea9fbcb01e506dd98b25dbff0d9d5793` |
| Hosted SCHEMA-01D | Verified receipt purpose digest `sha256:78294f31cf18c949527d504eb038abe7fd2894e2b794a79784144bc05dc50da3`. Receipt file SHA-256 `0bb21d715a080d600840a7d6d9e08099e1aa3753461219871f6517b08a8ce44b` |
| Isolated implementation reference | Commit `2cb8137ee2b72eaa2b86d0101a2a33654c58dcff`, tree `41c88dec88b9810cc5cd7545feab2e8a54e950ce`, bundle SHA-256 `1cef18338e7c7d5274179bdb594bb2ddd1269f18efdca2bceb10d3492cc6f70a` |
| Frozen DIST-001 and 32 DIST-002 cases | Replay result SHA-256 `edafd1219fe3aa3216b9356a7feb84d203a76b0220c5941ab9521329e9f465cf` |

The receipt was verified at the protected baseline against the exact hosted bytes and applies to the scoped development use `V1-DIST-01/DIST-01A`. Retain the detached signature and verification evidence in the maintainer's evidence archive. A future production consumer must substantiate the saved verification at that baseline and recheck current issuer authority, revocation, validity and subject applicability with a separately selected receipt adapter. [Hosted issuer record](s4-schema-01d-hosted-issuer.json) [Hosted qualification](https://github.com/acblabs/agent-assure/actions/runs/52896139185/attempts/3)

## BASE-06 and the candidate release entry

Select the static preview, containment, receipt and recovery design for scoped engineering against this exact subject. Preserve the historical plan digest `sha256:b97ee803c366370923dd4dd56cfabc0d0d2aecc1629f6de34a26885499edb2cf` and historical S4 row digest `sha256:4702142a04ce5b04f37167149c0ed31a3515a4a393fe0c3a954d8e649298b663` in their prior review. The archived framing was unavailable. The reviewed roadmap has SHA-256 `8fc2e6e6f83b6a6ac6c27492473de8690b9360eac584131b6e8b42785f4386eb`. [Protected BASE-06 applicability](s4-preview-prerequisites.md)

For this occurrence, select the unique fenced `release-train.json` block from those exact roadmap bytes. Decode it as JSON with duplicate-key rejection. Encode the whole object with RFC 8785 and hash those exact bytes with SHA-256. Select the unique S4 `1.0.0a4` row from the same object and measure it the same way. The plan digest is `sha256:497d4d1e78e63381fa08019a201b8742c1511933a30a0e4acb8989646272fffe`. The row digest is `sha256:71c6c8f4515bf1ed69348fbc95c8bc02fc787cb412bfe83881b2882b6fec82f5`.

Select the documented external tree derivation over the exact candidate Git objects. It enumerates directories and regular or executable file blobs in UTF-8 path byte order, binding the path, mode and each file's size and original SHA-256. It rejects unsupported modes and duplicate paths. Hash `agent-assure:preview-source-tree-manifest/v1`, one NUL and the RFC 8785 manifest to obtain `sha256:e424f6b97f70a916b1915827f96ed2856c4925f90a3e863f2d64811974951496`. The manifest contains 3,433 files and 1,267 directories. [Protected tree and exact release binding design](s4-alpha-publication-bootstrap.md#resolve-the-source-receipts-and-channel-identities)

The candidate entry digest is `sha256:80032b757bd41e5dd4e289debd9adae42337901f90254a01addc51d0774dba2c`. It hashes the RFC 8785 object with `domain` equal to `agent-assure/release-entry-source-projection/v1` and `payload` equal to the exact release entry without its own digest. The ordered source tickets are `V1-EVID-01`, `V1-TRUST-02`, `V1-IO-01`, `V1-NUM-02`, and `V1-STAT-01`. The final publication ticket is `V1-DIST-01`. Selection of the release-plan authority, independent reviewers and external verification profiles is pending. Obtain the authenticated exact entry and five signed closures under those established credentials before governed use.

## Selected isolated implementation

Develop the installed orchestration entry points, deterministic draft and verification logic, synthetic authority and channel interfaces, and native measurement command on the reviewed separate orchestration candidate. Run exact preflight and obtain an authenticated controller start before implementation. Use a separately installed orchestration wheel when measuring writers. Use the retained and immutable payload distribution bytes for consumer and channel evidence. Preserve the frozen cases and runtime and lock inputs.

Use the existing `test (3.11)` installed qualification step and its recursive archive retention to measure synthetic writer and installed consumer checks. Keep the source CI workflow and engineering exporter byte identities used by the exact-alpha replay. Select the writer's per-contract original schema, canonical projection, complete instance dependency graph, exact alpha compatibility cell, all emitted records and their consuming paths under separate protected writer integration decisions.

The later publication workflow review selects the exact GitHub prerelease and production PyPI routes, protects the GitHub and PyPI environments, and binds the additional production PyPI Trusted Publisher. It also selects the production receipt, authority and channel adapters. Obtain separate owner approval over the exact workflows, approved digests and targets. An independent read-only verifier must download both channels' files and verify exact inventories and bytes, complete the clean install and retain the inert receipt with assurance activation `false`. [Publication and read-back design](s4-alpha-publication-bootstrap.md#publish-and-verify-under-separate-authority)
