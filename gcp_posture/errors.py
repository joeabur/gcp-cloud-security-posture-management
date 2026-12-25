"""Explicit errors raised by cloud-provider adapters and checks."""


class AuditError(Exception):
    """Base class for expected audit failures."""


class PermissionDeniedError(AuditError):
    """The caller lacks permission to complete a check."""


class NotAssessedError(AuditError):
    """Available evidence is insufficient to assess a check safely."""


class ProviderError(AuditError):
    """The provider request failed for a reason other than permissions."""
