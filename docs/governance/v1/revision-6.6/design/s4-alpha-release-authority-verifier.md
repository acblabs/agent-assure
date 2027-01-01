# Sprint 4 release authority verifier development scope

Proposed for protected owner review under `maintainer_development` with `NO_INDEPENDENT_REVIEW`. Authorization effect `none`.

## Exact design inputs

| Subject | Binding |
| --- | --- |
| Protected engineering baseline | `322c5bc3518a8c0510f2d1b2aca256dd92f93c98`, tree `523638d509c46736e1144696aaa90b138cb3d27c` |
| Release occurrence | `acblabs/agent-assure`, repository node `R_kgDOTFjuOg`, S4, package `1.0.0a4` |
| Exact release source | `11e632ab9db313da7487713e5e49f9b6e59fdbb4`, Git tree `d9193694f8ba391fddc4d832127557ecc8b60c89` |
| External source-tree projection | `sha256:e424f6b97f70a916b1915827f96ed2856c4925f90a3e863f2d64811974951496` |
| Canonical release plan and S4 row | `sha256:497d4d1e78e63381fa08019a201b8742c1511933a30a0e4acb8989646272fffe` and `sha256:71c6c8f4515bf1ed69348fbc95c8bc02fc787cb412bfe83881b2882b6fec82f5` |
| Exact candidate entry | `sha256:80032b757bd41e5dd4e289debd9adae42337901f90254a01addc51d0774dba2c` |
| Unsigned authority profile reviewed with this scope | `sha256:2480e35eb04abb3366184b0df0fed8db4731e1d708797601733c62d0a0c647e9` |
| Unsigned subject and synthetic replay evidence | `sha256:0290c7835ac9eab3e6411fd78b3153c0ec2209ad1f67520c4f12ff17a7960589` |
| Proposed future enrollment path | `docs/governance/v1/revision-6.6/design/s4-alpha-release-plan-and-closure-authority.json` |

The existing engineering design specifies the plan projection, ordered source-ticket list and source-tree derivation. Preserve those definitions and the recorded historical commitments. [Protected orchestration design](s4-alpha-publication-orchestration.md) · [Protected bootstrap design](s4-alpha-publication-bootstrap.md)

## Isolated implementation

Select batch `s4-alpha-release-authority-verifier-01` for unsplit ticket `V1-DIST-01`, scope `alpha-release-plan-and-closure-verifier`, with `integration=none`. Permit only `scripts/verify_s4_release_authority.py` and `tests/unit/governance/test_s4_release_authority.py`. Pin the default dependency lock and selected design and verifier references. Run the local preflight and obtain the protected isolated start before implementation.

Develop a read-only verifier of the release-plan binding and five independent closures. It prepares the verified evidence for the existing `AlphaDraftAuthority.release_entry` boundary. Use immutable public observations for GitHub authority and scoped synthetic enrollments, keys and signatures for tests. During isolated development, exercise the consumer through a separately installed exact writer reference or a consumer fixture. The writer push at `5f12ead93f7c4291ae5214d62240907e9d24ddbc` remains the reference for the interface. Writer paths and release workflows require their respective protected decisions.

Authenticate the production enrollment's own introducing merge, exact effective bytes, role, competence, nonauthorship, custody, validity and current revocation state. Use a trusted observation time and recheck current authority after signature verification. Treat verifier code, native OpenSSH and observation inputs as qualification subjects. An eventual production selection binds their measured identities and the exact enrollment scope.

Use OpenSSH SSHSIG with Ed25519 and the scoped `agent-assure-s4-release-plan-v1` and `agent-assure-s4-source-closure-v1` namespaces. Verify the original detached signatures over the exact RFC 8785 UTF-8 domain and payload object with no trailing newline. The plan includes the SHA-256 of the adopted enrollment bytes. Reconstruct the five source-receipt payloads for `V1-EVID-01`, `V1-TRUST-02`, `V1-IO-01`, `V1-NUM-02` and `V1-STAT-01`, in that order. Check all ticket, source, role and accepted-status bindings. Retain original and projection digests and compute both the external closure digest and the runtime closure digest from the same verified ordered receipts using their respective established framing. Verify the candidate and complete scoped reference graph at the consumer boundary.

## Qualification evidence

- Exercise six valid native signatures under synthetic role-separated keys and the applicable existing consumer with all references resolved. Verify that a synthetic result carries authorization effect `none`.
- Reject changed or ambiguously parsed bytes, duplicate or extra fields, key, role or namespace substitutions, inconsistent candidate, entry or tree projections, stale or revoked authority, violation of reviewer independence, and missing, extra, duplicated, reordered or nonaccepted receipts.
- Reject mismatched scope or unresolved graph references. Check both closure digest framings and exact frozen DIST-001 and all 32 DIST-002 outcomes. Preserve the distinction between the release source Git tree and the external source-tree projection.
- Retain exact candidate commit and tree, lock and executable measurements, the positive and adverse results, and a focused maintainer review. Qualify production attestations from the exact installed or deployed verifier only after the relevant integration and adoption.

A later protected decision selects the verified production profile and signer enrollments. The release-plan authority and independent reviewer sign their exact subjects after that selection under their established separate custody. Publication applicability, the two channel workflows, and approval of the exact distribution bytes require their separate decisions.
