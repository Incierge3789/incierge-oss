"""git-lock-broker: Multi-agent Git Concurrency Lock Broker."""
__version__ = "0.1.0"
from .broker import GitLockBroker, LockTimeoutError
__all__ = ["GitLockBroker", "LockTimeoutError"]
