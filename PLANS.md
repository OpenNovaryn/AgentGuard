# AgentGuard 0.1.0 delivery plan

Owner: OpenNovaryn. The release target is a public, MIT-licensed Python CLI and a
verified GitHub release. Publication to package registries is outside this plan.

| Milestone | Check before moving on | State |
| --- | --- | --- |
| 1. Preflight | Workspace, tooling, authenticated owner and remote existence | Done. Empty local main and no existing remote found |
| 2. Research and design | Current configuration sources, namesakes, trust boundaries, package identity | Sources reviewed. Writing research notes |
| 3. Engine | Bounded traversal, validated policy, sorted and deduplicated findings | Pending |
| 4. Detection | Seven categories, stable IDs and per-rule positive and negative tests | Pending |
| 5. CLI | Scan, focused audits, inspection, setup and four report formats | Pending |
| 6. Verification | Unit and integration tests, lint, formatting, typing, coverage | Pending |
| 7. Security and performance | Review findings, mitigations, measured synthetic benchmark | Pending |
| 8. Documentation | Five language editions, checked links, assets, contribution guide | Pending |
| 9. Automation and packages | Pinned CI actions, local build, clean installation and artifact checks | Pending |
| 10. Publication | Inspect history and staged changes, recheck ownership, publish and match HEAD | Pending |
| 11. Release | Green CI, annotated tag, tag validation, verified GitHub assets | Pending |
| 12. Handover | Verify public URLs, permissions, checksums, limitations and remaining work | Pending |

## Decisions

- Use the distribution name `opennovaryn-agentguard` and command `agentguard`.
  Keep installation isolated from other projects with the same command name.
- Treat repository data as untrusted. Emit fixed evidence labels and relative
  locations only. Use synthetic inputs for evaluation.
- Separate display filters from policy enforcement. Report skipped work and
  keep explicit controls for ignoring project policy on untrusted branches.
- Keep validation and release separate. Require successful checks before tagging
  and again before publishing artifacts. Never force-push or replace a release.
