"""Consent enforcement and evidence receipts for AI agents."""
from .agents import ProtectedAgent, ProtectedTool, tool_spec
from .errors import *  # noqa: F401,F403
from .errors import GovernanceBlocked, GovernanceError
from .models import (ApprovalDecision, ApprovalRequest, Claim, ClaimStatus, ConsentGrant, Decision, Effect, EventType,
                     EvidenceItem, EvidenceReceipt, GovernanceEvent, GovernanceRequest, GovernedResult, GrantKind, Policy,
                     PolicyRule, Principal, Risk, SourceType)
from .plugins import Plugin, PluginManifest, ProcessPlugin
from .proof.evidence import Capture, EvidenceConfig
from .proof.receipts import render_text, verify_receipt
from .runtime import Execution, ExecutionContext, Governance, ToolSpec, current_execution, propagate

__version__ = "0.1.0"
API_VERSION = "v1"
