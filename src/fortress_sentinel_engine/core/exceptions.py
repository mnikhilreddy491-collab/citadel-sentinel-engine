# Exceptions
class PolicyError(Exception):
    """Base exception for all policy graph kernel operations."""
    pass

class CycleError(PolicyError):
    """Raised when a policy inheritance cycle is detected."""
    pass

class InconsistentMROError(CycleError):
    """Raised when policy linearization fails (inconsistent MRO)."""
    pass

class SecretCycleError(PolicyError):
    """Raised when secret variable interpolation contains a cycle."""
    pass

class DepthError(PolicyError):
    """Raised when variable interpolation depth exceeds limit."""
    pass

class ResolutionError(PolicyError):
    """Raised when a secret or environment variable cannot be resolved."""
    pass
