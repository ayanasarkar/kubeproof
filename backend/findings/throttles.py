"""Rate limits. Kept apart from http.py: DRF imports these while it is still loading its views."""
import hashlib

from rest_framework.throttling import SimpleRateThrottle


class Throttle(SimpleRateThrottle):
    """Count per signed-in user, per scanner key, per agent, or per address otherwise."""

    scope = "anon"

    def get_cache_key(self, request, view):
        from .auth import KEY_PREFIX, account_of  # late import: auth imports DRF too

        header = request.META.get("HTTP_AUTHORIZATION", "")
        if header.startswith("Bearer " + KEY_PREFIX):
            ident = "key:" + hashlib.sha256(header.encode()).hexdigest()[:24]
        elif agent := request.META.get("HTTP_X_KUBEPROOF_AGENT", ""):
            ident = "agent:" + agent[:32]
        else:
            ident = account_of(request) or self.get_ident(request)
        return self.cache_format % {"scope": self.scope, "ident": ident}


class AnalyzeThrottle(Throttle):
    scope = "analyze"  # its own budget, so browsing the dashboard never blocks the scanner


class RegistryThrottle(Throttle):
    scope = "registry"


class RecheckThrottle(Throttle):
    scope = "recheck"


class DiscloseThrottle(Throttle):
    scope = "disclose"


class KeysThrottle(Throttle):
    scope = "keys"


class EnrollThrottle(Throttle):
    scope = "enroll"


class AgentThrottle(Throttle):
    scope = "agent"
