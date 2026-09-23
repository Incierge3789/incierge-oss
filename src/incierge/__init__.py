"""incierge — Autonomous Zero-Human Operations & Governance Engine.

Open-source core runtime providing semantic safety sandbox, atomic git lock brokerage,
falsifiable quality gates, and zero-human sprint protocols.
"""

__version__ = "0.1.0"
__author__ = "Incierge Open Source Authors"
__license__ = "Apache-2.0"

from incierge.sandbox.interceptor import evaluate_command, SandboxDecision
from incierge.broker.lock import GitLockBroker
from incierge.gate.selfcheck import check_empty_judgement, check_precommit

__all__ = [
    "__version__",
    "evaluate_command",
    "SandboxDecision",
    "GitLockBroker",
    "check_empty_judgement",
    "check_precommit",
]
