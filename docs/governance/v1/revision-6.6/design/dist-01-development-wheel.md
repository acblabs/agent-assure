# V1-DIST-01 development wheel verification

The owner decision selects isolated Sprint 4 engineering under `s4-dist-engineering-01` with scope `reproducible-development-wheel`. The scope authorizes two offline locked builds, installation of the matching wheel, and the selected installed checks on the exact candidate below. It authorizes local evidence retention with `authorization_effect=none`.

| Input | Exact value |
| --- | --- |
| Protected base commit | `f54fa296691a2e711c9d070fdf84fdb4a8f9c94a` |
| Protected base tree | `228a92306de5a8cf9b259ecaa8d6cf912ecade35` |
| Wheel candidate commit | `7ef0363245171fd45d0f46b12e5ed78ed1b52435` |
| Wheel candidate tree | `23b804a7b13aec2aab876c1641799f7770e78bf8` |
| V1-IO-01 reviewed commit | `a44aec2532bf4ec3a58395e70e0b9e289b49bd8b` |
| V1-STAT-01 reviewed commit | `4b1b07bcc18c9c001acd6fc1844ccb899fe6d3cc` |
| `requirements.lock` SHA-256 | `2de9fca12aabe466ecbc6b6586b6fd24333c0401a60f65fb627627399d65fea2` |
| Development version | `1.0.0a3.dev0` |

The candidate composes the reviewed IO and STAT changes on the protected base. The grant pins the exact changed blobs and the build and installed-check inputs. Before any build, verify the hosted protected owner decision, the local preflight, and the controller's isolated result for this candidate. Compare the recorded candidate commit and tree to the Git object used for both checkouts.

1. Build the wheel in two separate fresh Windows Python 3.11 build environments and clean detached checkouts of the selected commit. Install build dependencies offline from the hash-locked requirements. Use the existing `build` and Hatchling versions from the lock with `SOURCE_DATE_EPOCH=1783036800`. Record tool versions, lock SHA-256, each wheel filename and each wheel SHA-256. A digest mismatch holds installation and verification.
2. Create a third fresh environment outside the source checkouts. Install the locked dependencies offline and the matching wheel with its exact SHA-256. Compare the wheel bytes to the SHA-256 in the pip installation report. Record `pip check`, version and import paths resolved inside that environment.
3. Use the installed CLI to export the 42 frozen schemas and compare their bytes to the candidate inventory. Run the installed schema migration, numerical, temporal and synthetic CLI checks selected by `.github/workflows/ci.yml`. Run the IO and STAT fixture selections with their test and fixture inputs copied outside the checkout. Verify imports of both implementation modules resolve inside the fresh install. Record the check results and the test input SHAs.

The permitted review mode is `maintainer_development` with `NO_INDEPENDENT_REVIEW`. Integration, writer acceptance, method admission, activation and public distribution retain their separate decisions.
