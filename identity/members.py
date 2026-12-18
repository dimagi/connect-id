"""Who may still use an Application: a member whose membership is active, or was revoked less
than 14 days ago. A revoked member's honest queued actions still arrive, and their config shows them revoked, so
no new capture starts. The grace is judged against PersonalID's receipt time.
"""

from datetime import timedelta

from django.db.models import Q

GRACE = timedelta(days=14)


def usable_filter(now):
    """A filter for memberships active, or revoked less than GRACE before `now`."""
    return Q(revoked_at=None) | Q(revoked_at__gt=now - GRACE)
