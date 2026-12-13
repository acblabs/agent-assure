# Historical campaign writer preflight input

This synthetic fixture is an actual archived execution used solely as input to
the current package's typed catalog/campaign preflight checks. It is not a
development-produced campaign or authorization artifact. Its catalog,
campaign, result, descriptor, and synthetic RunSet retain their original
producer/evaluator identities and digests.

It was produced with the pinned `v0.7.0` wheel installed in an isolated local
environment, using the original git-tag source module
`tests/unit/mutation/test_campaign.py`. The exact historical recipe calls
`_fixture()` and then `_campaign(suite, source, seed=17,
operator_ids=("drop-material-evidence-link",))`; it serializes the resulting
catalog, campaign, and the actual operator execution's result, descriptor,
mutated payload, suite digest and generation timestamp with their original
JSON projections. The two exact original historical tests passed separately
against that installed package, as recorded in `original-results.xml`.

The fixture and original JUnit raw-byte hashes, source/wheel identities, and
typed identity digests are bound in `provenance.json`. The current development
tests verify the fixture's exact input digest binding, parse the original
wire models and run the unchanged preflight assertions. Neither historical
descriptor generation nor publication is attempted by the development
package. The archive does not qualify the full persisted-generation reader
or any release.
