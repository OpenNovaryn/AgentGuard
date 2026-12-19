# Why OpenNovaryn built AgentGuard

**Research snapshot, 19 December 2026.** A reviewer receives a proposed change
that adds an agent instruction, a local tool launcher and a workflow. What
should the reviewer examine before trusting that checkout? This question
sets the scope for version 0.1.0.

This review compares published documentation. We did not install the tools
below, execute their examples or run a comparative accuracy benchmark.
The [compatibility matrix](compatibility.md) describes the subset covered by
OpenNovaryn's tests. A file listed in the research notes is a candidate input.

## Identity and scope

The name is shared. [WhitzardAgent/AgentGuard](https://github.com/WhitzardAgent/AgentGuard)
describes checks around model and tool calls and an auditor for stored traces.
[GoPlusSecurity/agentguard](https://github.com/GoPlusSecurity/agentguard)
describes runtime protection through agent hooks and uses the same
`agentguard` command name. These are independent projects.

Use **AgentGuard by OpenNovaryn**, the repository `OpenNovaryn/AgentGuard`
and the Python distribution `opennovaryn-agentguard` together to identify
this release. Install from this repository or its release artifacts in a
dedicated virtual environment. A command name alone cannot establish origin.

## Comparable tools and trade-offs

| Project | Documented capabilities | Implication for our design |
| --- | --- | --- |
| [Aguara](https://github.com/garagon/aguara) | Local deterministic checks for instructions, agent settings, MCP, workflows, packages and lockfiles. Includes a threat intelligence snapshot. | Substantial overlap already exists. Keep the initial Python rules easy to inspect and leave package reputation to dedicated tools. |
| [skill-audit](https://github.com/ondrej-merkun/skill-audit) | Looks for skills, plugins and project instructions across multiple clients. Offers local model review alongside deterministic rules. | Let the operator select a tree and audit it without configuring a model or enumerating installed clients. |
| [Cisco Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner/blob/main/FEATURE.md) | Examines skill content with static signatures, bytecode checks and optional behavioral and model analysis. | A small scanner can draw attention to bundled execution paths. It cannot infer all cross-file behavior or establish that binaries are safe. |
| [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) | Supports live server inspection, offline analysis of captured JSON and several independent analysis engines. | A client configuration can be reviewed before a server is launched. It cannot reveal the descriptions or behavior that the server will return. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Scans directories and Git patches. Supports rule-specific entropy thresholds, redaction and structured reports. | Use context to limit noisy matches. Keep matched values out of findings. Check commit history separately when investigating a leak. |
| [zizmor](https://github.com/zizmorcore/zizmor) | Specializes in CI configuration, including GitHub Actions template injection and other workflow risks. | Cover selected workflow patterns during repository review. Use a dedicated workflow analyzer for broader coverage. |
| [Trivy](https://github.com/aquasecurity/trivy) | Examines repositories, container images and other targets for vulnerabilities, misconfiguration and secrets. | Keep operating system package inventories, image analysis and vulnerability databases outside the initial scanner. |

## Where a small CLI can help

- **Before opening an unfamiliar checkout.** Review the selected directory
  without activating a skill, starting a server, resolving an environment
  variable or fetching a referenced resource. An untrusted repository may
  also contain exclusions or suppressions. Use independently reviewed policy
  for a merge gate.
- **During code review.** Connect a finding to a relative path, line, stable
  rule ID and concrete remediation. Keep severity separate from confidence.
  A quoted instruction in a training example can look like an active request.
  A reviewer needs a narrow way to document that distinction.
- **When sharing results.** Prefer a fixed description of the match over a
  source excerpt. Paths and rule IDs can still reveal project structure.
  Restrict access to reports and make incomplete coverage visible.
- **Across developer machines and CI.** Target Python 3.11+ on Windows,
  Linux and macOS. Test both Windows and POSIX paths using synthetic data.
  Keep the examples consistent across five documentation languages.

These are design priorities. The comparison provides no evidence of superior
detection rates or exclusive features.

## Project files identified in vendor documentation

| Client or format | Repository inputs to review | Interpretation limits |
| --- | --- | --- |
| OpenAI Codex | [Instructions](https://developers.openai.com/codex/guides/agents-md/) in `AGENTS.md` or `AGENTS.override.md`, [project configuration](https://developers.openai.com/codex/config-basic/) in `.codex/config.toml` and [skills](https://developers.openai.com/codex/skills/) under `.agents/skills/`. | Trust and directory precedence affect which files load. [Approval prompts and sandbox permissions](https://developers.openai.com/codex/agent-approvals-security/) are independent. Disabling prompts can coexist with a read-only sandbox. |
| Claude Code | [Project instructions](https://code.claude.com/docs/en/memory) in `CLAUDE.md`, `.claude/CLAUDE.md` or `.claude/rules/`. [Settings](https://code.claude.com/docs/en/settings) include `.claude/settings.json` and `.claude/settings.local.json`. Project [MCP servers](https://code.claude.com/docs/en/mcp) appear under `mcpServers` in `.mcp.json`. | A [permission mode](https://code.claude.com/docs/en/permissions) that bypasses prompts differs from a setting that disables that mode. Local and managed settings can change the result. |
| Cursor | [Project rules](https://cursor.com/docs/context/rules) use `.cursor/rules/*.mdc`. [MCP definitions](https://cursor.com/docs/context/mcp) use `.cursor/mcp.json` and `mcpServers`. | A rule's path filters and activation mode affect when it applies. The linked vendor pages now redirect to documentation that also discusses other clients. |
| GitHub Copilot | [Repository instructions](https://docs.github.com/en/copilot/how-tos/configure-custom-instructions/add-repository-instructions) include `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md` and `AGENTS.md`. [Project skills](https://docs.github.com/en/copilot/concepts/agents/about-agent-skills) can live in `.github/skills/`, `.agents/skills/` or `.claude/skills/`. | Features vary by client. The [VS Code MCP reference](https://code.visualstudio.com/docs/copilot/reference/mcp-configuration) distinguishes portable `.mcp.json` with `mcpServers` from editor-managed `.vscode/mcp.json` with `servers`. |
| Agent Skills | The [format specification](https://agentskills.io/specification) defines `SKILL.md` with YAML front matter and Markdown, plus optional scripts, references and assets. | The `allowed-tools` field is experimental. A declaration warrants review but does not prove that any client granted a permission. |
| GitHub Actions | [Workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax) places YAML files in `.github/workflows/`. Review triggers, job and workflow permissions, step inputs and action references together. | Repository settings, organization policy and the triggering event can change effective permissions. |

MCP transport and authorization guidance applies across clients. Each client
chooses its own configuration format. For example, the
[Codex configuration reference](https://developers.openai.com/codex/config-reference/)
defines `mcp_servers` in TOML. A static `http_headers` value, a reference
in `env_http_headers` and an environment variable name in
`bearer_token_env_var` carry different evidence about where a secret lives.
Forwarding a sensitive variable can warrant review even when its value is
absent from the file.

## How security guidance shapes review

| Source | Review question | Boundary of a static check |
| --- | --- | --- |
| OWASP [LLM01:2026 Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/) | Does retrieved project text contain a hidden or conflicting directive? | Language patterns suggest intent. They cannot predict model behavior or detect every encoding. |
| OWASP [LLM03:2026 Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/) | Could a narrowly scoped tool or an approval step replace an unrestricted capability? | A file describes requested capabilities. Actual privileges depend on the host and downstream enforcement. |
| OWASP [Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) | Review goal hijacking (ASI01), tool misuse (ASI02), privilege abuse (ASI03) and supply chain risks (ASI04) when evaluating instructions and launchers. | A floating package reference is a reason to verify its source. It does not establish compromise. |
| [MCP security best practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices) | Can the operator review the command before launch, restrict local access and protect remote traffic? Distinguish remote cleartext URLs from loopback development endpoints. | Client configuration cannot prove consent, sandbox enforcement, token audience validation or the absence of token passthrough. |
| [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use) | Are permissions minimal, external actions pinned to reviewed full commit SHAs and untrusted event values kept out of inline script source? Does a privileged trigger process untrusted code? | Pinning fixes a revision. It does not establish the trustworthiness of that revision or of dependencies it downloads. |

The references guide rule design and remediation. A scan neither audits every
control in these publications nor confers OWASP certification.

## Licensing and attribution

OpenNovaryn releases its own code and documentation under the
[MIT license](../LICENSE). The projects above retain their own licenses.
For example, the linked repositories identify Gitleaks and zizmor as MIT,
Aguara and Trivy as Apache-2.0, and WhitzardAgent/AgentGuard as GPL-3.0.
This review uses descriptions of documented behavior and links to the
originals. It imports no external signatures, source files, logos or corpora.

Contributors should write original rules and synthetic fixtures. Before
proposing third-party material, identify the exact source revision, its
license and any notice or redistribution requirements. A public repository
alone is insufficient evidence of permission to redistribute its contents.
