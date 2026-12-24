"""OpenTelemetry bridge: each governance event becomes a short span. Needs opentelemetry-api."""
from __future__ import annotations

from typing import Any, Optional

from .models import GovernanceEvent
from .runtime import Governance


def attach(governance: Governance, tracer: Optional[Any] = None) -> None:
    from opentelemetry import trace
    tracer = tracer or trace.get_tracer("governance_os")

    def on_event(event: GovernanceEvent) -> None:
        with tracer.start_as_current_span(f"governance.{event.type.value.lower()}") as span:
            for key in ("id", "execution_id", "trace_id", "agent_id", "session_id", "module", "action", "resource",
                        "decision", "policy_version", "outcome"):
                value = getattr(event, key)
                if value is not None:
                    span.set_attribute(f"governance.{key}", value)
    governance.subscribe(on_event)
