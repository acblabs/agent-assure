# Sprint 4 preview prerequisite decision proposal

**Requested disposition:** accept current BASE-06 applicability for the scoped development of the Sprint 4 preview. Proposed for the accountable owner to review in `maintainer_development` under `NO_INDEPENDENT_REVIEW`. Authorization effect `none`.

## Exact decision subject

| Subject | Reviewed reference |
| --- | --- |
| Occurrence | S4, `1.0.0a4`, `stable-1.0`, package preview, `V1-DIST-01/DIST-01A` |
| Reference Git source | Commit `45e81d171d8f5454f203c7ca16efb5c2e83f8552`, tree `d0034875f2ece5845b66a36fa254f7e867826829` |
| Archived BASE-06 decision input | `ADR-V1-RELEASE-REGISTRY` SHA-256 `805d6a0b991b094c0923ce28ad742e0d3fbe60cdfecfbb1bf1f04814fbe42be2` |
| Archived preview/support policy inputs | Original policy SHA-256 `425869cc4016f3eef166698248766e429b6267414dfa4645852757248158909d`. Corrected successor policy SHA-256 `45981d7a3bc9a98973f3d9b62d625982fda8b38fb08e0cbdc689eb0e00b47a27`. |
| Canonical release-train projection | `sha256:b97ee803c366370923dd4dd56cfabc0d0d2aecc1629f6de34a26885499edb2cf` |
| Canonical full S4 roadmap entry | `sha256:4702142a04ce5b04f37167149c0ed31a3515a4a393fe0c3a954d8e649298b663` |
| GitHub target | Repository `acblabs/agent-assure`, node ID `R_kgDOTFjuOg`, exact tag `v1.0.0a4`, prerelease |
| Production PyPI target | `https://pypi.org`, normalized project `agent-assure`, exact package version `1.0.0a4` |

The historical correction validity cap was `2026-12-07T23:31:10.233520Z`. The requested finding is prospective applicability of the named static preview rules to this occurrence. Operational support and EOL remain governed by their own decisions. The exact candidate-bound release-entry digest will be measured and authenticated once the alpha source is selected.

## Preview policy proposed for adoption

- Publish the approved wheel and sdist with identical SHA-256 digests on both channels. The signed GitHub expected inventory also declares the capability, dependency lock, provenance, SBOM and signature evidence. Production PyPI carries exactly the declared wheel and sdist. Use an exact pin or explicit prerelease opt-in. TestPyPI is optional preflight. Mixed indexes are prohibited.
- Bind the authoritative release entry and exactly one accepted independent receipt per source ticket in this order, `V1-EVID-01`, `V1-TRUST-02`, `V1-IO-01`, `V1-NUM-02`, `V1-STAT-01`. `V1-DIST-01` is the final publication ticket.
- Require separate approval of the exact alpha workflow, publisher, Git commit and tree, artifact digests, target-specific inventories and validity before public writes. A distinct verifier without publisher credentials confirms both channel inventories, common artifact bytes, and a clean install of the exact downloaded production wheel.
- Treat incomplete upload as incomplete publication. A retry may complete the same approved inventory only after verifying the existing bytes and the approval's remaining applicability. An immutable conflict holds publication for the owner to contain by yank or abandonment and a new version under the applicable channel policy. Declared artifact bytes are immutable.
- The preview completion has `authorization_effect=none` and `assurance_profile_activated=false`.

The owner can record applicability by approving this exact proposal through the protected owner process. Record any narrower limits in the decision. Applicability begins with that authenticated decision and depends on the continued validity of the named inputs, target identities and recovery policy and on the absence of revocation. Scope or policy changes require fresh owner review.

## Separate schema and dispatch decisions

The owner confirms the assigned repository maintainer and their documented `schema_compatibility` competence and current receipt-issuing authority. The maintainer verifies and issues or confirms one evidence-bound SCHEMA-01D `implementation_acceptance` for the exact schema/package implementation and preview consumer scope. Review the full [42-contract wire inventory](../../sprint2/wire-contract-inventory.json), including `preview-publication/v1`, `channel-artifact-manifest/v1` and `channel-publication-receipt/v1`, with field bounds, canonical projections, compatibility and the installed schema bytes.

If alpha schema/package preparation is needed to obtain those exact materials, place it in a separately selected schema scope before starting the dependent writer. The protected controller then checks the selected DIST writer and qualification scopes with their applicable evidence. Final publication approval and independent read-back are subsequent decisions. [Revision 6.6 verification procedure](../README.md)