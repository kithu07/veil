"""Example plugin: outside working hours, actions that change something need a person.

It runs in its own process and receives no arguments, because it does not ask for `args.read`.
"""
from datetime import datetime, timezone

from governance_os.plugin_host import serve


class BusinessHours:
    manifest = {
        "id": "business-hours", "name": "Business hours", "version": "1.0.0", "category": "policy",
        "description": "Asks for approval outside working hours (UTC).",
        "required_capabilities": ["decide"],
        "config_schema": {"type": "object", "additionalProperties": False, "required": ["start", "end"],
                          "properties": {"start": {"type": "integer"}, "end": {"type": "integer"}, "hour": {"type": "integer"}}},
    }

    def initialize(self, config):
        self.config = config

    def before_execution(self, request):
        hour = self.config.get("hour", datetime.now(timezone.utc).hour)  # "hour" makes the example repeatable
        if self.config["start"] <= hour < self.config["end"] or request["action"].endswith(".read"):
            return None
        return {"effect": "ASK", "reason": f"it is {hour}:00 UTC, outside working hours"}


if __name__ == "__main__":
    serve(BusinessHours())
