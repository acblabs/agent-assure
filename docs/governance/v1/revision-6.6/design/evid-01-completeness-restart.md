# V1-EVID-01 evidence completeness and restart handling

This isolated prototype evaluates evidence completeness for a selected predicate. Its input is a finite fixture roster of required sequence domains, decoded observations, and verifier-supplied admission facts. Its output describes fixture evidence coverage with no authorization effect.

## Coverage and restarts

- Bind each required domain to the selected run and scope digest, producer and epoch, channel and event class, and authority contract identity and digest. Require an explicit nonempty roster for the predicate. Unresolved membership or an unrecognized domain claiming in-scope evidence holds completeness.
- Use the existing `producer-terminal-count/v1` admission and closure checks for each required domain. Closure needs the selected marker, the exactly filled half-open range with matching count and ordered-identity digest, and the independently admitted gap disposition. Early markers remain pending. Known loss and unresolved gaps keep affected coverage open. EOF, run completion, and arrival order carry no closure authority.
- Evaluate completeness across all required domains. Opening a successor epoch creates a separate coverage obligation for that epoch. Keep the original epoch's gaps, loss, and closure attached to that epoch when work resumes. Preserve accepted closure facts and identify any later contradiction that invalidates the affected coverage conclusion.
- Deduplicate exact redelivery by source event identity across shards. Conflicting bytes for the same identity and new evidence contradicting accepted closure invalidate affected coverage. Distinct identities stay distinct even when their payloads match. Transport order supplies neither source identity nor causal edges.

## Consumer fixtures

Start with an independent reference or fixtures covering closed and incomplete predicate rosters, early and mismatched markers, missing or cleared gaps, known loss, normal termination with open coverage, and producer restart with both open and closed predecessor epochs. Include cross-shard exact duplicates, identity conflicts, distinct equal records, and late records behind accepted closure. Compare resumed evaluation to replay of the same fixture history. Keep the protected ordering tests and accepted wire schemas as pinned inputs.
