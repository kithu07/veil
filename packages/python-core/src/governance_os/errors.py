"""Structured exceptions. Everything that stops a tool from running is a GovernanceBlocked."""
from __future__ import annotations

from typing import Any, Optional


class GovernanceError(Exception):
    code = "governance_error"

    def __init__(self, message: str, **details: Any) -> None:
        super().__init__(message)
        self.message = message
        self.details = details

    def to_dict(self) -> dict:
        return {"code": self.code, "message": self.message}


class ConfigurationError(GovernanceError):
    code = "configuration_error"


class PolicyValidationError(ConfigurationError):
    code = "policy_invalid"


class StorageError(GovernanceError):
    code = "storage_unavailable"


class IncompatibleVersionError(GovernanceError):
    code = "incompatible_version"


class IntegrityError(GovernanceError):
    code = "integrity_failure"


class AuthorizationError(GovernanceError):
    """The caller may not perform an administrative or approval operation."""

    code = "not_authorized"


class ConsentStateError(GovernanceError):
    code = "consent_state"


class NotFoundError(GovernanceError):
    code = "not_found"


class PluginError(GovernanceError):
    code = "plugin_error"


class GovernanceBlocked(GovernanceError):
    """The protected operation did not run."""

    code = "blocked"

    def __init__(self, message: str, *, decision: Any = None, request_id: Optional[str] = None,
                 execution_id: Optional[str] = None, **details: Any) -> None:
        super().__init__(message, **details)
        self.decision = decision
        self.request_id = request_id
        self.execution_id = execution_id


class ActionDenied(GovernanceBlocked):
    code = "action_denied"


class PolicyIndeterminate(GovernanceBlocked):
    code = "policy_indeterminate"


class ConsentRequired(GovernanceBlocked):
    """Raised when on_ask="raise". Approve `request_id`, then call the tool again unchanged."""

    code = "consent_required"


class ConsentDenied(GovernanceBlocked):
    code = "consent_denied"


class ConsentExpired(GovernanceBlocked):
    code = "consent_expired"


class ApprovalInvalid(GovernanceBlocked):
    code = "approval_invalid"


class DuplicateExecution(GovernanceBlocked):
    code = "duplicate_execution"


class ContextLost(GovernanceBlocked):
    code = "context_lost"


class GovernanceUnavailable(GovernanceBlocked):
    code = "governance_unavailable"


class ToolTimeout(GovernanceError):
    """The tool did not finish in time. Whether it took effect is unknown."""

    code = "tool_timeout"


class RecordingError(GovernanceError):
    """The tool DID run, but its outcome could not be recorded. `result` holds what it returned."""

    code = "recording_failed"

    def __init__(self, message: str, *, result: Any = None, error: Optional[BaseException] = None) -> None:
        super().__init__(message)
        self.result = result
        self.error = error
