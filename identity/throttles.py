"""The mobile identity endpoints' throttles: one scope each, per user, in the shared throttle cache,
beside the global defaults."""

from utils.rest_framework import ServiceAwareUserRateThrottle


class IdentityConfigThrottle(ServiceAwareUserRateThrottle):
    scope = "identity_config"


class IdentityActionsThrottle(ServiceAwareUserRateThrottle):
    scope = "identity_actions"
