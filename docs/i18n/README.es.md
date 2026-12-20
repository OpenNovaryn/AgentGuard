# AgentGuard by OpenNovaryn

![AgentGuard banner](../../assets/banner.svg)

[English](../../README.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md) · [日本語](README.ja.md) · [Tiếng Việt](README.vi.md)

Comprobaciones de seguridad locales para proyectos de programación con IA. Revisa instrucciones, ajustes de MCP, habilidades y flujos de GitHub Actions antes de darles acceso al repositorio.

## Instalación y uso

Desde este repositorio, usa Python 3.11 o posterior. El primer bloque contiene los comandos; el segundo muestra un análisis sin hallazgos a modo de ejemplo. Si no puedes activar el entorno, ejecuta los binarios de `.venv` directamente.

```sh
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install .
agentguard --version
agentguard scan .
agentguard scan . --no-config --fail-on high
agentguard scan . --format sarif --output agentguard-report.sarif
agentguard audit mcp ./config.json
agentguard audit skill ./skills/example
agentguard audit workflow ./.github/workflows
agentguard rules list
agentguard rules show AG-SEC-001
agentguard doctor
agentguard init
```

```text
OpenNovaryn / AgentGuard

Scanned 1 file(s); 0 finding(s) across 0 rule(s).
Severity: CRITICAL 0, HIGH 0, MEDIUM 0, LOW 0, INFO 0
Duration: 0.001 s
```

## Qué analiza

Revisa las instrucciones de Codex, Claude Code, Cursor y GitHub Copilot, además de configuraciones comunes de MCP, paquetes de habilidades y flujos de trabajo. Detecta indicios de secretos, comandos peligrosos, instrucciones sospechosas y riesgos de configuración, permisos y automatización.

## Configuración y CI

Ejecuta `agentguard init` para crear un `agentguard.toml` de ejemplo. Usa `--no-config` para ignorar la política del proyecto cuando revises cambios no fiables. Formatos: terminal, JSON, SARIF y Markdown. En CI, ejecuta `agentguard scan . --no-config --fail-on high`: el código 0 indica que no se alcanzó el umbral, 1 indica que un hallazgo lo alcanzó y 2 indica que el análisis falló o quedó incompleto. Usa `--fail-on off` para generar solo el informe.

**Proyectos existentes:** usa una línea base revisada para que CI falle solo por hallazgos nuevos. Usa una línea base de una rama o un artefacto de confianza, no del PR analizado. Consulta la [guía de línea base](../configuration.md#reviewed-baselines).

```sh
agentguard scan . --no-config --fail-on off --save-baseline ../agentguard-baseline.json
agentguard scan . --no-config --baseline ../agentguard-baseline.json --fail-on high
```

## Privacidad y límites

El análisis funciona sin Internet ni telemetría y no ejecuta archivos analizados. El informe omite líneas del código fuente y valores de credenciales. Comprueba los falsos positivos y la cobertura; un resultado limpio o una puntuación alta no certifican la seguridad. Si falla, ejecuta `agentguard doctor`, comprueba la ruta y prueba `--verbose`.

[Configuración](../configuration.md) · [Contribuir](../../CONTRIBUTING.md) · [Informar de un problema de seguridad](../../SECURITY.md) · [Hoja de ruta](../../ROADMAP.md)

[MIT](../../LICENSE) · [OpenNovaryn](https://github.com/OpenNovaryn)
