"""Local-only command-line interface for AgentGuard."""

from dataclasses import replace
from os.path import abspath
from pathlib import Path
from typing import Annotated

import typer

from agentguard import __version__
from agentguard.config import DEFAULT_POLICY, Settings, load, severity, threshold
from agentguard.engine.baseline import load_baseline, save_baseline
from agentguard.engine.models import AgentGuardError, Mode
from agentguard.engine.runner import REGISTRY
from agentguard.engine.runner import scan as run_scan
from agentguard.reports import render, rule_data
from agentguard.utils.files import input_path, is_protected, write_new

app = typer.Typer(no_args_is_help=True, add_completion=False, pretty_exceptions_enable=False)
audit = typer.Typer(no_args_is_help=True)
rules = typer.Typer(no_args_is_help=True)
app.add_typer(audit, name="audit", help="Audit a specific class of local input.")
app.add_typer(rules, name="rules", help="Inspect the bundled rules.")


def _error(message: str) -> typer.Exit:
    typer.echo(f"AgentGuard: {message}", err=True)
    return typer.Exit(2)


@app.callback(invoke_without_command=True)
def root(version: Annotated[bool, typer.Option("--version", is_eager=True)] = False) -> None:
    """Offline static security checks for AI agent projects."""
    if version:
        typer.echo(f"AgentGuard {__version__}")
        raise typer.Exit()


PathArgument = Annotated[Path, typer.Argument(help="Local file or directory to inspect.")]
FormatOption = Annotated[
    str | None, typer.Option("--format", help="terminal, json, sarif or markdown.")
]
OutputOption = Annotated[
    Path | None, typer.Option("--output", help="Write a new file; never overwrite.")
]
ThresholdOption = Annotated[
    str | None, typer.Option("--fail-on", help="info, low, medium, high, critical or off.")
]


def _emit(
    path: Path,
    mode: Mode,
    settings: Settings,
    output: Path | None,
    *,
    quiet: bool = False,
    verbose: bool = False,
    baseline: Path | None = None,
    baseline_output: Path | None = None,
) -> None:
    if quiet and verbose:
        raise _error("Use either --quiet or --verbose.")
    try:
        if baseline_output is not None and (baseline is not None or output is not None):
            raise AgentGuardError("--save-baseline cannot be used with --baseline or --output.")
        known = load_baseline(baseline) if baseline is not None else None
        result = replace(run_scan(path, mode=mode, settings=settings), baseline=known)
        if baseline_output is not None:
            if result.coverage.errors:
                raise AgentGuardError("Cannot save a baseline from an incomplete scan.")
            if is_protected(Path(abspath(baseline_output))):
                raise AgentGuardError("Choose a baseline output outside protected directories.")
            save_baseline(baseline_output, (item.fingerprint for item in result.findings))
            typer.echo("Saved baseline. Review it before use.", err=True)
        if quiet and settings.format == "terminal" and output is None:
            status = "Scan incomplete" if result.exit_code == 2 else "Scan complete"
            detail = f" ({len(result.new_findings)} new)" if known is not None else ""
            typer.echo(f"{status}: {len(result.findings)} finding(s){detail}.", err=True)
        else:
            body = render(result, settings.format, __version__, verbose=verbose)
            if output is not None:
                if is_protected(Path(abspath(output))):
                    raise AgentGuardError("Choose an output outside protected directories.")
                write_new(output, body)
            elif settings.format == "terminal" and settings.color != "never":
                head, _, rest = body.partition("\n")
                typer.secho(head, fg="green", bold=True, color=settings.color == "always" or None)
                typer.echo(rest, nl=False)
            else:
                typer.echo(body, nl=False)
    except AgentGuardError as exc:
        raise _error(str(exc)) from None
    except (OSError, UnicodeError):
        raise _error("Scan or report could not be completed.") from None
    raise typer.Exit(result.exit_code)


def _policy(path: Path, config: Path | None = None, *, ignore: bool = False) -> Settings:
    target = input_path(path)
    return load(target if target.is_dir() else target.parent, config, ignore=ignore)


@app.command("scan")
def scan(
    path: PathArgument = Path("."),
    report_format: FormatOption = None,
    output: OutputOption = None,
    fail_on: ThresholdOption = None,
    min_severity: Annotated[str | None, typer.Option("--min-severity")] = None,
    exclude: Annotated[
        list[str] | None, typer.Option("--exclude", help="Repeat to add exclusions.")
    ] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
    no_config: Annotated[
        bool, typer.Option("--no-config", help="Ignore target project policy.")
    ] = False,
    gitignore: Annotated[bool | None, typer.Option("--gitignore/--no-gitignore")] = None,
    score: Annotated[bool | None, typer.Option("--score/--no-score")] = None,
    color: Annotated[str | None, typer.Option("--color", help="auto, always or never.")] = None,
    quiet: Annotated[bool, typer.Option("--quiet", "-q")] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
    baseline: Annotated[
        Path | None,
        typer.Option("--baseline", help="Gate only new findings against a reviewed baseline."),
    ] = None,
    baseline_output: Annotated[
        Path | None,
        typer.Option("--save-baseline", help="Create a new snapshot without overwriting."),
    ] = None,
) -> None:
    """Scan local project files without executing them."""
    try:
        base = _policy(path, config, ignore=no_config)
        settings = replace(
            base,
            format=base.format if report_format is None else report_format,
            fail_on=base.fail_on if fail_on is None else threshold(fail_on),
            min_severity=base.min_severity if min_severity is None else severity(min_severity),
            exclude=(*base.exclude, *(exclude or ())),
            gitignore=base.gitignore if gitignore is None else gitignore,
            score=base.score if score is None else score,
            color=base.color if color is None else color,
        )
    except AgentGuardError as exc:
        raise _error(str(exc)) from None
    _emit(
        path,
        Mode.SCAN,
        settings,
        output,
        quiet=quiet,
        verbose=verbose,
        baseline=baseline,
        baseline_output=baseline_output,
    )


def _audit(
    path: Path,
    mode: Mode,
    report_format: str | None,
    output: Path | None,
    fail_on: str | None,
    no_config: bool,
    gitignore: bool | None,
) -> None:
    try:
        base = _policy(path, ignore=no_config)
        settings = replace(
            base,
            format=base.format if report_format is None else report_format,
            fail_on=base.fail_on if fail_on is None else threshold(fail_on),
            gitignore=base.gitignore if gitignore is None else gitignore,
        )
    except AgentGuardError as exc:
        raise _error(str(exc)) from None
    _emit(path, mode, settings, output)


@audit.command("mcp")
def audit_mcp(
    path: PathArgument,
    report_format: FormatOption = None,
    output: OutputOption = None,
    fail_on: ThresholdOption = None,
    no_config: Annotated[bool, typer.Option("--no-config")] = False,
    gitignore: Annotated[bool | None, typer.Option("--gitignore/--no-gitignore")] = None,
) -> None:
    """Inspect MCP configuration without starting or contacting servers."""
    _audit(path, Mode.MCP, report_format, output, fail_on, no_config, gitignore)


@audit.command("skill")
def audit_skill(
    path: PathArgument,
    report_format: FormatOption = None,
    output: OutputOption = None,
    fail_on: ThresholdOption = None,
    no_config: Annotated[bool, typer.Option("--no-config")] = False,
    gitignore: Annotated[bool | None, typer.Option("--gitignore/--no-gitignore")] = None,
) -> None:
    """Inspect an AI skill without installing or executing it."""
    _audit(path, Mode.SKILL, report_format, output, fail_on, no_config, gitignore)


@audit.command("workflow")
def audit_workflow(
    path: PathArgument,
    report_format: FormatOption = None,
    output: OutputOption = None,
    fail_on: ThresholdOption = None,
    no_config: Annotated[bool, typer.Option("--no-config")] = False,
    gitignore: Annotated[bool | None, typer.Option("--gitignore/--no-gitignore")] = None,
) -> None:
    """Inspect GitHub Actions workflow files statically."""
    _audit(path, Mode.WORKFLOW, report_format, output, fail_on, no_config, gitignore)


@rules.command("list")
def rules_list() -> None:
    """List available bundled rules."""
    for _, rule in sorted(REGISTRY.catalog.items()):
        typer.echo(f"{rule.id:<15} {rule.severity.value:<9} {rule.title}")


@rules.command("show")
def rules_show(rule_id: str) -> None:
    """Show one rule and its remediation guidance."""
    rule = REGISTRY.catalog.get(rule_id.upper())
    if rule is None:
        raise _error("Unknown rule ID. Use 'agentguard rules list'.")
    for key, value in rule_data(rule).items():
        typer.echo(f"{key}: {value}")


@app.command()
def doctor() -> None:
    """Check that the installed package and bundled rules are available."""
    count = len(Settings().active(REGISTRY.catalog))
    typer.echo(f"AgentGuard {__version__}: {count} bundled rules available; no network checks run.")


@app.command()
def init(
    directory: Annotated[Path, typer.Argument(help="Existing local directory.")] = Path("."),
) -> None:
    """Create a new agentguard.toml without overwriting an existing file."""
    try:
        target = input_path(directory)
        if not target.is_dir():
            raise AgentGuardError("Select an existing directory.")
        write_new(target / "agentguard.toml", DEFAULT_POLICY)
    except AgentGuardError as exc:
        raise _error(str(exc)) from None
    typer.echo("Created agentguard.toml.")


def main() -> None:
    app(prog_name="agentguard")


if __name__ == "__main__":
    main()
