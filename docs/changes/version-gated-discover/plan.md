# Plan

1. Change request-family version filtering and test that modern scans include `server/discover` while older scans exclude it and retain `initialize`.
2. Add the one post-negotiation observation at the connection boundary. Test request shape, count, logging outcomes, and connection survival when the observation fails.
3. Run focused tests, full build, and `shadowJar`; inspect request budgets if the new connection send changes a declared operation budget.
4. Push a reviewable branch, verify CI, squash-merge the PR, sync local main, and remove the worktree after confirming no work remains there.
