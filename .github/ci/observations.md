# CI observations and replay

The `engineering checks` aggregate requires all 12 source jobs. The original 11
jobs run their existing checks. The `development-policy` job runs the transport
tests, including two offline observations of the same source attempt.

The minimum-dependency lane uses CPython 3.11.17 for its Python 3.11 job.
This is the tagged release's verified interpreter with the same dependency
lock and complete test suite. The rolling Python 3.11 release check remains
in the main test matrix.

After a successful push to `main`, the read-only `Engineering evidence`
workflow verifies the source workflow ID, tested commit and tree, all 22
expanded jobs including the aggregate, and the uploaded ZIP digest. It reads
one bounded member and compares the exact expected bytes without extracting
or running anything from the archive. Only the observer's own revision runs
in the observer job.

The source and observer formats are `ci-rehearsal/v1` and `ci-observation/v1`.
These reports record transport and integrity only. They issue no decisions and
have no effect on development, integration, qualification or release authority.
Keep `observe` out of required pull request checks. It runs after a successful
default-branch push.

## Verify replay

1. Locate a successful `ci` push on `main` and its completed observer run.
2. Re-run all jobs **on the observer only** while the source artifact is available.
3. Download both `ci-observation-<run>-<attempt>-collector-<id>-<attempt>` archives.
   Check their SHA-256 digests against GitHub's artifact metadata.
4. Compare the two `index.json` files. Require equal source records, source archive
   digests, artifact IDs, collector commits and collector run IDs. Require distinct
   collector attempts, 12 successful source job entries, the same 22 native jobs,
   an empty `decisions` array and `authorization_effect` equal to `none`.

A partial rerun cannot combine jobs from multiple attempts. If a fresh source
observation is needed, rerun all source jobs together. To test offline from a
Git checkout, run `python -I -B -m unittest discover -s .github/ci -v`.
