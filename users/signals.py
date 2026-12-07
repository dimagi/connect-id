import logging

from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.dispatch import receiver

from utils.security_log import LOGIN_FAILED, LOGIN_SUCCEEDED, log_security_event


@receiver(user_login_failed)
def log_login_failed(sender, credentials, **kwargs):
    """A username and password were refused: Basic auth, the OAuth password grant or the admin login."""
    log_security_event(LOGIN_FAILED, username=credentials.get("username"))


@receiver(user_logged_in)
def log_login_succeeded(sender, user, **kwargs):
    """A session was started, which only the admin login does. API calls authenticate on every request."""
    log_security_event(LOGIN_SUCCEEDED, logging.INFO, user_id=user.pk)
