"""Rate limits. Kept apart from http.py: DRF imports these while it is still loading its views."""
from rest_framework.throttling import SimpleRateThrottle


class Throttle(SimpleRateThrottle):
    """Count per signed-in user, or per address otherwise."""

    scope = "anon"

    def get_cache_key(self, request, view):
        from .auth import account_of  # late import: auth imports DRF too

        ident = account_of(request) or self.get_ident(request)
        return self.cache_format % {"scope": self.scope, "ident": ident}


class AnalyzeThrottle(Throttle):
    scope = "analyze"  # its own budget, so browsing the dashboard never blocks the scanner


class RegistryThrottle(Throttle):
    scope = "registry"
