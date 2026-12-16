import os
from datetime import timedelta

from celery import Celery
from celery.schedules import crontab

# set the default Django settings module for the 'celery' program.
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "connectid.settings")

app = Celery("connectid")

# Using a string here means the worker doesn't have to serialize
# the configuration object to child processes.
# - namespace='CELERY' means all celery-related configuration keys
#   should have a `CELERY_` prefix.
app.config_from_object("django.conf:settings", namespace="CELERY")

# Load task modules from all registered Django app configs.
app.autodiscover_tasks()

app.conf.beat_schedule = {
    "delete_old_messages": {
        "task": "messaging.tasks.delete_old_messages",
        "schedule": timedelta(hours=24),
    },
    # Todo; jira ticket CI-727
    # "resend_notifications_for_undelivered_messages": {
    #     "task": "messaging.tasks.resend_notifications_for_undelivered_messages",
    #     "schedule": timedelta(hours=1),
    # },
    "upload_connect_users_to_superset": {
        "task": "users.tasks.upload_connect_users_to_superset",
        "schedule": crontab(hour=0, minute=0),
    },
    "upload_configuration_sessions": {
        "task": "users.tasks.upload_configuration_sessions",
        "schedule": crontab(hour=2, minute=0),
    },
    "clear_expired_oauth_tokens": {
        "task": "users.tasks.clear_expired_oauth_tokens",
        "schedule": crontab(day_of_week="sun", hour=2, minute=0),
    },
    # Identity Services. Each identity task expires when its next run is due, so a run that hasn't started by
    # then is dropped rather than piling up behind a busy worker.
    # The vault's results and events. A run takes a lock and stops after 20 seconds, so runs never
    # overlap.
    "drain_vault_outbox": {
        "task": "identity.tasks.drain_vault_outbox",
        "schedule": timedelta(seconds=30),
        "options": {"expires": 30},
    },
    # Commands and flag notices still unsent a minute after they were queued.
    "resend_unsent_vault_messages": {
        "task": "identity.tasks.resend_unsent_vault_messages",
        "schedule": timedelta(minutes=1),
        "options": {"expires": 60},
    },
}
