class ReconXError(Exception):
    pass


class ConfigError(ReconXError):
    pass


class ScopeError(ReconXError):
    pass


class AuthorizationDeclined(ReconXError):
    pass


class TargetResolutionError(ReconXError):
    pass
