/** Structured errors. Everything that stops a tool from running is a GovernanceBlocked. */
import type { Decision } from "./models.js";

export class GovernanceError extends Error {
  readonly code: string = "governance_error";
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
  }
}
export class ConfigurationError extends GovernanceError { override readonly code: string = "configuration_error"; }
export class PolicyValidationError extends ConfigurationError { override readonly code = "policy_invalid"; }
export class StorageError extends GovernanceError { override readonly code = "storage_unavailable"; }
export class IncompatibleVersionError extends GovernanceError { override readonly code = "incompatible_version"; }
export class IntegrityError extends GovernanceError { override readonly code = "integrity_failure"; }
/** The caller may not perform an administrative or approval operation. */
export class AuthorizationError extends GovernanceError { override readonly code = "not_authorized"; }
export class ConsentStateError extends GovernanceError { override readonly code = "consent_state"; }
export class NotFoundError extends GovernanceError { override readonly code = "not_found"; }
export class PluginError extends GovernanceError { override readonly code = "plugin_error"; }

export interface BlockDetails { decision?: Decision | null; requestId?: string | null; executionId?: string | null }

/** The protected operation did not run. */
export class GovernanceBlocked extends GovernanceError {
  override readonly code: string = "blocked";
  readonly decision: Decision | null;
  readonly requestId: string | null;
  readonly executionId: string | null;
  constructor(message: string, details: BlockDetails = {}, options?: ErrorOptions) {
    super(message, options);
    this.decision = details.decision ?? null;
    this.requestId = details.requestId ?? null;
    this.executionId = details.executionId ?? null;
  }
}
export class ActionDenied extends GovernanceBlocked { override readonly code = "action_denied"; }
export class PolicyIndeterminate extends GovernanceBlocked { override readonly code = "policy_indeterminate"; }
/** Thrown when onAsk is "throw". Approve `requestId`, then call the tool again unchanged. */
export class ConsentRequired extends GovernanceBlocked { override readonly code = "consent_required"; }
export class ConsentDenied extends GovernanceBlocked { override readonly code = "consent_denied"; }
export class ConsentExpired extends GovernanceBlocked { override readonly code = "consent_expired"; }
export class ApprovalInvalid extends GovernanceBlocked { override readonly code = "approval_invalid"; }
export class DuplicateExecution extends GovernanceBlocked { override readonly code = "duplicate_execution"; }
export class ContextLost extends GovernanceBlocked { override readonly code = "context_lost"; }
export class GovernanceUnavailable extends GovernanceBlocked { override readonly code = "governance_unavailable"; }

/** The tool did not finish in time. Whether it took effect is unknown. */
export class ToolTimeout extends GovernanceError { override readonly code = "tool_timeout"; }
/** The tool DID run, but its outcome could not be recorded. */
export class RecordingError extends GovernanceError {
  override readonly code = "recording_failed";
  constructor(message: string, readonly result?: unknown, options?: ErrorOptions) { super(message, options); }
}
export type BlockedClass = new (message: string, details?: BlockDetails, options?: ErrorOptions) => GovernanceBlocked;
