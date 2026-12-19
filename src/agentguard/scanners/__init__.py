"""Only these built-in rule packs can run in the scanner."""

from agentguard.rules import Registry, agents, skills, text, workflow


def builtins() -> Registry:
    result = Registry()
    result.register(text.RULES, text.scan)
    result.register(skills.RULES, skills.scan)
    result.register(agents.RULES, agents.scan)
    result.register(workflow.RULES, workflow.scan)
    return result
