"""Secureworks-specific exceptions."""


class SecureworksError(RuntimeError):
    pass


class SecureworksAuthError(SecureworksError):
    pass


class SecureworksQueryError(SecureworksError):
    pass


class SecureworksConnectionError(SecureworksError):
    pass
