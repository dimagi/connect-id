"""Who the mobile identity endpoints serve: an active, unlocked account.

They take PersonalID's Basic password only. Basic refuses an inactive account but not a locked one, and locking the
account is how a stolen phone is cut off, so both are refused here, whatever authenticated the request.
"""

from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import BasePermission

from users.const import ErrorCodes


class UsableAccount(BasePermission):
    """Refuse an inactive or locked account as unauthenticated (401)."""

    def has_permission(self, request, view):
        if getattr(request.user, "is_locked", False):
            raise AuthenticationFailed({"error_code": ErrorCodes.LOCKED_ACCOUNT})
        if not request.user.is_active:
            raise AuthenticationFailed({"error_code": ErrorCodes.INVALID_CREDENTIALS})
        return True
