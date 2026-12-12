# Genuine historical positive control-efficacy root inputs

These are exact retained root files produced during the original two successful
integration tests replayed using the pinned `v0.7.0` wheel and tagged source.
`original-results.xml` is the unchanged JUnit record. `provenance.json` binds
every raw input byte, its original test-output path, tag, wheel, test module,
and complete test-definition digests. The original tests were not modified.

The development package only reads and validates these individual roots and
the original configuration bytes. It checks the retained typed metrics,
applicability, canonical selection, custom profile, packet/report identity,
and bound raw report/config hashes. This does not call the historical writer,
reconstruct a descriptor, open a full persisted campaign generation, or
rewrite any historical producer identity. It also does not qualify release
or grant authority.
