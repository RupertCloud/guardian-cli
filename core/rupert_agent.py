"""
Rupert Security Agent

Master security orchestrator that coordinates Guardian's full agent stack
(Planner, Tool Selector, Analyst, Reporter) to deliver Rupert Security:
Guardian's flagship comprehensive end-to-end security assessment.

Rupert sits one level above the existing agents - it sets strategic intent
per phase, enforces scope/safety constraints, and produces an executive-grade
final verdict.
"""

from typing import Dict, Any, List, Optional

from core.agent import BaseAgent
from ai.prompt_templates import (
    RUPERT_SYSTEM_PROMPT,
    RUPERT_PHASE_PLAN_PROMPT,
    RUPERT_FINAL_VERDICT_PROMPT,
)


# Canonical Rupert assessment phases, in execution order
RUPERT_PHASES = ["recon", "discovery", "scanning", "analysis", "reporting"]

# Depth presets - controls how aggressive the assessment is
DEPTH_PRESETS: Dict[str, Dict[str, Any]] = {
    "quick": {
        "phases": ["recon", "discovery", "analysis", "reporting"],
        "max_steps": 8,
        "description": "Fast surface scan: passive recon + active discovery + AI summary",
    },
    "standard": {
        "phases": RUPERT_PHASES,
        "max_steps": 15,
        "description": "Full Rupert assessment: all phases with default tool coverage",
    },
    "deep": {
        "phases": RUPERT_PHASES,
        "max_steps": 25,
        "description": "Deep dive: all phases with extended tool coverage and correlation",
    },
}


class RupertAgent(BaseAgent):
    """Master security orchestrator for Rupert Security assessments."""

    def __init__(self, config, gemini_client, memory):
        super().__init__("Rupert", config, gemini_client, memory)

    async def execute(self, **kwargs) -> Dict[str, Any]:
        """Run the strategic phase planner. Concrete execution lives in the
        WorkflowEngine which consumes the rupert_security.yaml workflow."""
        depth = kwargs.get("depth", "standard")
        target_type = kwargs.get("target_type", "unknown")
        return await self.plan_phases(depth=depth, target_type=target_type)

    async def plan_phases(
        self,
        depth: str = "standard",
        target_type: str = "unknown",
    ) -> Dict[str, Any]:
        """Ask the AI to lay out the strategic plan for this Rupert run.

        Returns a dict with the planned phases, the AI's rationale, and the
        depth preset used.
        """
        if depth not in DEPTH_PRESETS:
            depth = "standard"
        preset = DEPTH_PRESETS[depth]

        prompt = RUPERT_PHASE_PLAN_PROMPT.format(
            target=self.memory.target,
            target_type=target_type,
            depth=depth,
        )

        result = await self.think(prompt, RUPERT_SYSTEM_PROMPT)

        plan = {
            "depth": depth,
            "phases": preset["phases"],
            "max_steps": preset["max_steps"],
            "preset_description": preset["description"],
            "ai_plan": result["response"],
            "reasoning": result["reasoning"],
        }

        self.log_action("Plan", f"depth={depth} phases={','.join(preset['phases'])}")
        return plan

    async def final_verdict(
        self,
        phases_completed: List[str],
        attack_chains: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Produce Rupert's executive-grade verdict at the end of the run."""
        findings_summary = self._format_findings_by_severity()
        tools_executed = self._format_tools_executed()

        prompt = RUPERT_FINAL_VERDICT_PROMPT.format(
            target=self.memory.target,
            phases_completed=", ".join(phases_completed) or "none",
            tools_executed=tools_executed or "none",
            findings_summary=findings_summary,
            attack_chains=attack_chains or "No correlated attack chains identified",
        )

        result = await self.think(prompt, RUPERT_SYSTEM_PROMPT)

        verdict = {
            "verdict": result["response"],
            "reasoning": result["reasoning"],
            "risk_rating": self._extract_risk_rating(result["response"]),
            "findings_count": len([f for f in self.memory.findings if not f.false_positive]),
        }

        self.log_action("Verdict", verdict["risk_rating"])
        return verdict

    def _format_findings_by_severity(self) -> str:
        """Group active findings by severity for the verdict prompt."""
        if not self.memory.findings:
            return "No findings recorded"

        buckets: Dict[str, List[str]] = {}
        for finding in self.memory.findings:
            if finding.false_positive:
                continue
            severity = finding.severity.lower()
            buckets.setdefault(severity, []).append(finding.title)

        if not buckets:
            return "No active findings (all marked as false positives)"

        lines = []
        for severity in ["critical", "high", "medium", "low", "info"]:
            if severity not in buckets:
                continue
            lines.append(f"{severity.upper()} ({len(buckets[severity])}):")
            for title in buckets[severity][:10]:
                lines.append(f"  - {title}")
            if len(buckets[severity]) > 10:
                lines.append(f"  ... and {len(buckets[severity]) - 10} more")

        return "\n".join(lines)

    def _format_tools_executed(self) -> str:
        """Summarise tool executions for the verdict prompt."""
        if not self.memory.tool_executions:
            return ""

        seen: Dict[str, int] = {}
        for execution in self.memory.tool_executions:
            seen[execution.tool] = seen.get(execution.tool, 0) + 1

        return ", ".join(
            f"{tool} (x{count})" if count > 1 else tool
            for tool, count in sorted(seen.items())
        )

    @staticmethod
    def _extract_risk_rating(response: str) -> str:
        """Pull the RISK_RATING line out of Rupert's verdict, if present."""
        for line in response.splitlines():
            stripped = line.strip()
            if stripped.upper().startswith("RISK_RATING"):
                _, _, value = stripped.partition(":")
                rating = value.strip().strip("*").strip().upper()
                for known in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]:
                    if known in rating:
                        return known
        return "UNKNOWN"
