# AgentGuard 0.1.0 delivery plan

Owner: OpenNovaryn. The release target is a public, MIT-licensed Python CLI and a
verified GitHub release. Publication to package registries is outside this plan.

| Milestone | Check before moving on | State |
| --- | --- | --- |
| 1. Preflight | Workspace, tooling, authenticated owner and remote existence | Done. Empty local main and no existing remote found |
| 2. Research and design | Current configuration sources, namesakes, trust boundaries, package identity | Research notes saved in docs/research.md |
| 3. Engine | Bounded traversal, validated policy, sorted and deduplicated findings | Verified on Windows |
| 4. Detection | Seven categories, stable IDs and per-rule positive and negative tests | Verified on Windows |
| 5. CLI | Scan, focused audits, inspection, setup and four report formats | Verified on Windows |
| 6. Verification | Unit and integration tests, lint, formatting, typing, coverage | Verified on Windows |
| 7. Security and performance | Review findings, mitigations, measured synthetic benchmark | Verified on Windows |
| 8. Documentation | Five language editions, checked links, assets, contribution guide | Verified on Windows |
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

## 0.2.0 follow-up

- Add a reviewed baseline workflow without executing target files or adding dependencies.
- Verify the CLI across report formats, threshold and failure paths, and Windows packaging.
