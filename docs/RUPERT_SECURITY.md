# Rupert Security

**Rupert Security** is Guardian's flagship comprehensive security assessment.
It is an AI-orchestrated, end-to-end audit that combines reconnaissance, web
testing, network testing, and vulnerability scanning into a single command.

Rupert sits one level above Guardian's existing agents (Planner, Tool Selector,
Analyst, Reporter). It sets strategic intent for each phase, enforces
scope/safety constraints, and produces an executive-grade verdict at the end.

---

## Quick Start

```bash
# Standard end-to-end assessment
guardian rupert --target example.com

# Fast surface scan (recon + discovery + AI summary, no targeted scanning)
guardian rupert --target example.com --depth quick

# Deep dive with extended coverage
guardian rupert --target example.com --depth deep --target-type web

# Inspect the plan without running anything
guardian rupert --target example.com --depth standard --show-plan
```

> Windows users: `python -m cli.main rupert --target example.com`

---

## Depth Presets

| Depth      | Phases                                                      | Max Steps | Use When                                       |
|------------|-------------------------------------------------------------|-----------|------------------------------------------------|
| `quick`    | recon → discovery → analysis → reporting                    | 8         | Time-boxed surface scans                       |
| `standard` | recon → discovery → scanning → analysis → reporting         | 15        | Default - balanced coverage and speed          |
| `deep`     | recon → discovery → scanning → analysis → reporting         | 25        | Pre-launch audits, deeper correlation          |

The `standard` and `deep` presets share phases - `deep` extends step budget
and allows Rupert to drill deeper based on findings.

---

## What Rupert Runs

Rupert executes the `workflows/rupert_security.yaml` workflow, which covers:

1. **Passive Reconnaissance** - `subfinder`, `dnsrecon`
2. **Active Discovery** - `nmap`, `httpx`, `whatweb`, `wafw00f`
3. **Targeted Scanning** - `sslyze`, `ffuf`, `nuclei`, `nikto`
4. **AI Analysis** - correlation + false-positive filtering via the Analyst
5. **Reporting** - markdown/html/json report (per `output.format` config)

After the workflow completes, the Rupert agent produces a **final verdict**
with:

- **RISK_RATING**: CRITICAL / HIGH / MEDIUM / LOW / INFORMATIONAL
- **EXECUTIVE_SUMMARY**: 3-5 sentences for non-technical stakeholders
- **TOP_THREE_ISSUES**: highest-impact findings
- **RECOMMENDED_NEXT_STEPS**: concrete remediation priorities
- **CONFIDENCE**: low / medium / high with rationale

---

## CLI Reference

```
guardian rupert --target <target> [options]

Options:
  -t, --target TEXT          Target to assess (domain, IP, or URL)  [required]
  -d, --depth TEXT           Assessment depth: quick, standard, deep [default: standard]
      --target-type TEXT     Target type hint (web, network, domain, api, unknown)
  -c, --config PATH          Configuration file path [default: config/guardian.yaml]
  -m, --model TEXT           Override AI model
  -p, --provider TEXT        Override AI provider (gemini, openai, claude, openrouter)
      --show-plan            Show the depth preset plan without running
```

---

## Programmatic Usage

```python
import asyncio
from core.workflow import WorkflowEngine
from utils.helpers import load_config

config = load_config("config/guardian.yaml")
engine = WorkflowEngine(config, target="example.com")

results = asyncio.run(
    engine.run_rupert_security(depth="standard", target_type="web")
)

print(results["verdict"]["risk_rating"])
print(results["verdict"]["verdict"])
```

---

## Customising Rupert

- **Workflow steps**: edit `workflows/rupert_security.yaml`
- **Phase plans / depths**: edit `DEPTH_PRESETS` in `core/rupert_agent.py`
- **AI prompts**: edit `ai/prompt_templates/rupert.py`

Rupert reuses Guardian's existing agents and tool integrations - no new tool
wrappers are required.

---

## Safety

Rupert inherits all Guardian safety controls:

- **Scope validation** - blocks private networks by default (configurable)
- **Safe mode** - prevents destructive actions
- **Confirmation prompts** - configurable per-step
- **Audit logging** - every AI decision and tool execution is logged

You are still responsible for ensuring authorisation before scanning any
target. See the legal disclaimer in [README.md](../README.md).
