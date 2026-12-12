# Responsive sensitivity consumer fixture

These exact bytes are copied from an existing synthetic historical demo bundle:
`.tmp/s1-ci-candidate-20261031/linux-gates/existing-focused-demo-artifacts/responsive/`.
That bundle's `evidence-sensitivity.json` is byte-identical to the report in
`tests/golden/reports/evidence-sensitivity-responsive.json`, which is tracked in
the pinned `v0.7.0` tag (tag object `ea4b50bd461efd817b7dc2fa5591d06ed9599a6e`,
commit `3b060f4da94f4d0d80e7ae507580fce82ef9bf96`, report blob
`ea95fa63e59a5b030df1099d2485f79efbcdeebc`). The report's historical protocol
producer version is `0.7.0`. No artifacts were regenerated or relabelled.

Only the four required sibling input artifacts and their original manifest are
retained here. The report itself is already retained as the tagged golden.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `baseline.runset.json` | 4534 | `26538033bd0e907bb068df9d07d52b665f1415c1a84c5e4270ae4f66967a6c81` |
| `counterfactual.runset.json` | 4536 | `5d51e3e0e6155e5c0cd3f03cbdf4ad686469606f694eea7c2333490e4013885b` |
| `compiled-suite.json` | 1769 | `35e90e324be7ee31141230bc0024e46fd0f3d285fa16452061cb7a76482c605a` |
| `counterfactual-evaluation-summary.json` | 914 | `ebc8836d173db72b95f0bb909b0eb62c9cc80e0ea8e5794ee118a7e2c86203f0` |
| Tagged report (`evidence-sensitivity-responsive.json`) | 48983 | `b95799da764fdd1b63feab9d084bbeb45fdf055a23e0bc4f4aa7b85e17a1ad9c` |
| `release-artifact-manifest.json` | 4292 | `d4cd0b7ae9ac43613c9f7139808e22fc9a349bbdc10a2d8fb6510c7c8e9a0976` |

The development consumer test pins the manifest bytes, verifies each selected
file's role, length and raw SHA-256, and checks its full parsed payload against
the exact nested typed object in the independently pinned golden report before
passing the unchanged source inputs to the current compare, packet and gate
CLI operations. The original historical producer CLI still runs on the
released-package lane.

This is only a fixture subset, not a complete retained generation or new
release manifest. The original manifest records deterministic file digests,
not signatures, and there is no claim of new wheel provenance, qualification,
authorization or current producer execution.
