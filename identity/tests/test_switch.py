import pytest
from waffle import switch_is_active
from waffle.models import Switch

from flags.const import IDENTITY_SERVICES

pytestmark = pytest.mark.django_db


def test_the_switch_is_off_until_someone_turns_it_on():
    """The switch is made off by hand before deploy (flags/README.md). If it isn't, its first read makes it, off,
    so the identity URLs stay closed either way (07 §1.3).
    """
    Switch.objects.filter(name=IDENTITY_SERVICES).delete()

    assert not switch_is_active(IDENTITY_SERVICES)
    assert not Switch.objects.get(name=IDENTITY_SERVICES).active
