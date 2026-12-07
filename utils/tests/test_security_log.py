import base64
import logging

import pytest
from django.db import transaction
from django.urls import reverse
from oauth2_provider.models import Application
from rest_framework.test import APIRequestFactory

from users.const import ErrorCodes
from users.factories import ConfigurationSessionFactory, SessionPhoneDeviceFactory, UserDeviceInfoFactory, UserFactory
from users.unlock import unlock_and_issue_backup_code
from utils import request_context
from utils.security_log import log_security_event

LOGGER = "connectid.security"
REQUEST_LOGGER = "connectid.requests"


@pytest.fixture(autouse=True)
def capture(caplog):
    caplog.set_level(logging.INFO, logger=LOGGER)
    caplog.set_level(logging.INFO, logger=REQUEST_LOGGER)


def events(caplog, name=None):
    logged = [r.security_event for r in caplog.records if r.name == LOGGER]
    return [e for e in logged if name is None or e["event"] == name]


def basic(username, password):
    return "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()


class TestLogSecurityEvent:
    def test_outside_a_request_logs_only_its_own_fields(self, caplog):
        log_security_event("account_unlocked", logging.INFO, user_id=7)

        [record] = [r for r in caplog.records if r.name == LOGGER]
        assert record.security_event == {"event": "account_unlocked", "user_id": 7}
        assert record.getMessage() == "security_event event=account_unlocked user_id=7"
        assert record.levelno == logging.INFO

    def test_fields_that_are_none_are_left_out(self, caplog):
        log_security_event("otp_failed", user_id=None, reason="incorrect")

        assert events(caplog) == [{"event": "otp_failed", "reason": "incorrect"}]

    @pytest.mark.parametrize("value", ["a b", "x\nWARNING forged", "a=b", "", "x" * 65])
    def test_text_that_is_not_a_plain_token_is_masked(self, caplog, value):
        log_security_event("login_failed", username=value)

        [record] = [r for r in caplog.records if r.name == LOGGER]
        assert record.security_event["username"] == "?"
        assert "\n" not in record.getMessage()
        assert "forged" not in record.getMessage()


class TestClientIp:
    def ip(self, forwarded_for=None, remote_addr="10.0.0.9"):
        extra = {"REMOTE_ADDR": remote_addr}
        if forwarded_for is not None:
            extra["HTTP_X_FORWARDED_FOR"] = forwarded_for
        return request_context.client_ip(APIRequestFactory().get("/", **extra))

    def test_client_supplied_forwarded_for_entries_are_ignored(self):
        # NUM_PROXIES is 2. The client sent "1.2.3.4", the ALB appended the client's address, kamal-proxy the ALB's.
        assert self.ip("1.2.3.4, 203.0.113.7, 10.0.0.5") == "203.0.113.7"

    def test_no_forwarded_for_uses_remote_addr(self):
        assert self.ip() == "10.0.0.9"

    def test_ipv6(self):
        assert self.ip("2001:db8::1, 10.0.0.5") == "2001:db8::1"

    @pytest.mark.parametrize("value", ["fe80::1%eth0 user_id=1", "fe80::1%x\nWARNING forged", "fe80::1%eth0"])
    def test_an_ipv6_scope_id_is_masked(self, value):
        # ipaddress accepts any text after "%" as an IPv6 scope ID, newlines included.
        assert self.ip(value) == "?"

    def test_text_that_is_not_an_address_is_masked(self):
        # Fewer entries than proxies: the request skipped one, so the entry used is the caller's own text.
        assert self.ip("evil\nWARNING forged") == "?"


@pytest.mark.django_db
class TestRequestLine:
    def test_has_the_client_ip_and_a_request_id(self, auth_device, caplog):
        auth_device.post("/users/heartbeat", {}, HTTP_X_FORWARDED_FOR="203.0.113.7, 10.0.0.5")

        [record] = [r for r in caplog.records if r.name == REQUEST_LOGGER]
        assert record.request_log["ip"] == "203.0.113.7"
        assert len(record.request_log["request_id"]) == 16
        assert f"ip=203.0.113.7 request_id={record.request_log['request_id']}" in record.getMessage()

    def test_each_request_has_its_own_id(self, auth_device, caplog):
        auth_device.post("/users/heartbeat", {})
        auth_device.post("/users/heartbeat", {})

        first, second = (r.request_log["request_id"] for r in caplog.records if r.name == REQUEST_LOGGER)
        assert first != second

    def test_the_context_is_closed_after_the_request(self, auth_device):
        auth_device.post("/users/heartbeat", {})

        assert request_context.current() is None

    def test_a_successful_request_logs_no_security_event(self, auth_device, caplog):
        response = auth_device.post("/users/heartbeat", {})

        assert response.status_code == 200
        assert events(caplog) == []


@pytest.mark.django_db
class TestRefusedRequests:
    def test_a_security_event_shares_the_ip_and_request_id_of_its_request_line(self, api_client, caplog):
        api_client.post("/users/heartbeat", {}, HTTP_X_FORWARDED_FOR="203.0.113.7, 10.0.0.5")

        [request_line] = [r.request_log for r in caplog.records if r.name == REQUEST_LOGGER]
        [event] = events(caplog)
        assert event == {
            "event": "auth_failed",
            "reason": "not_authenticated",
            "route": "/users/heartbeat",
            "ip": "203.0.113.7",
            "request_id": request_line["request_id"],
        }

    def test_wrong_password_logs_the_username_once(self, api_client, user, caplog):
        response = api_client.post("/users/heartbeat", {}, HTTP_AUTHORIZATION=basic(user.username, "wrong"))

        assert response.status_code in (401, 403)
        [event] = events(caplog)
        assert event["event"] == "login_failed"
        assert event["username"] == user.username
        assert "wrong" not in caplog.text

    def test_a_forged_username_is_masked(self, api_client, caplog):
        api_client.post("/users/heartbeat", {}, HTTP_AUTHORIZATION=basic("x\nWARNING forged line", "wrong"))

        [event] = events(caplog, "login_failed")
        assert event["username"] == "?"
        assert "forged" not in caplog.text

    def test_invalid_session_token_logs_its_error_code(self, api_client, caplog):
        api_client.post(reverse("confirm_backup_code"), {}, HTTP_AUTHORIZATION="Bearer not-a-token")

        [event] = events(caplog)
        assert event["event"] == "auth_failed"
        assert event["reason"] == ErrorCodes.INVALID_TOKEN
        assert "not-a-token" not in caplog.text

    def test_login_from_a_different_device(self, api_client, caplog):
        user = UserFactory(password="new_pass")
        UserDeviceInfoFactory(user=user, raw_password="old_pass")
        UserDeviceInfoFactory(user=user, raw_password="new_pass")

        api_client.post("/users/heartbeat", {}, HTTP_AUTHORIZATION=basic(user.username, "old_pass"))

        assert [e["event"] for e in events(caplog)] == ["login_failed", "login_from_different_device"]
        assert events(caplog)[1]["user_id"] == user.pk

    def test_oauth_password_grant_failure(self, client, caplog):
        application = Application(
            name="app",
            client_type=Application.CLIENT_CONFIDENTIAL,
            authorization_grant_type=Application.GRANT_PASSWORD,
        )
        application.raw_client_secret = application.client_secret
        application.save()
        user = UserFactory(password="right")

        response = client.post(
            reverse("oauth2_provider:token"),
            data={"grant_type": "password", "username": user.username, "password": "wrong"},
            HTTP_AUTHORIZATION=basic(application.client_id, application.raw_client_secret),
        )

        assert response.status_code == 400
        [event] = events(caplog)
        assert event["event"] == "login_failed"
        assert event["username"] == user.username
        assert event["route"] == "/o/token/"
        assert event["ip"] == "127.0.0.1"

    def test_a_403_from_a_view_outside_drf_is_logged(self, client, caplog):
        response = client.get(reverse("fetch_users"))

        assert response.status_code == 403
        [event] = events(caplog)
        assert event["event"] == "request_denied"
        assert event["status"] == 403
        assert event["route"] == "/users/fetch_users"

    def test_a_refusal_returned_by_a_view_is_logged(self, session_client, caplog):
        session = ConfigurationSessionFactory(is_phone_validated=False)

        response = session_client(session).post(reverse("confirm_backup_code"), {})

        assert response.status_code == 403
        [event] = events(caplog)
        assert event["event"] == "request_denied"
        assert event["status"] == 403

    def test_bad_health_check_token(self, client, settings, caplog):
        settings.HEALTH_CHECK_TOKENS = ["secret"]

        response = client.get("/status/?token=guess")

        assert response.status_code == 404
        [event] = events(caplog)
        assert event["event"] == "health_check_denied"
        assert "guess" not in caplog.text

    def test_bad_health_check_token_from_a_signed_in_admin(self, client, settings, caplog):
        # /status/ is an async view, so the event must not load the session's user from the database there.
        settings.HEALTH_CHECK_TOKENS = ["secret"]
        admin = UserFactory(is_staff=True, is_superuser=True)
        client.force_login(admin, backend="django.contrib.auth.backends.ModelBackend")

        response = client.get("/status/?token=guess")

        assert response.status_code == 404
        assert len(events(caplog, "health_check_denied")) == 1

    def test_admin_login_failure_and_success(self, client, caplog):
        admin = UserFactory(password="right", is_staff=True, is_superuser=True)
        login_url = reverse("admin:login")

        client.post(login_url, {"username": admin.username, "password": "wrong"})
        client.post(login_url, {"username": admin.username, "password": "right"})

        failed, succeeded = events(caplog)
        assert (failed["event"], failed["username"]) == ("login_failed", admin.username)
        assert (succeeded["event"], succeeded["user_id"]) == ("login_succeeded", admin.pk)


@pytest.mark.django_db
class TestCodes:
    url = reverse("confirm_backup_code")

    def test_wrong_backup_code(self, authed_client_token, user, caplog):
        user.set_recovery_pin("1234")
        user.save()

        response = authed_client_token.post(self.url, data={"recovery_pin": "4321"})

        # The client is told with a 200, so only the security event shows the failure.
        assert response.status_code == 200
        [event] = events(caplog)
        assert event["event"] == "backup_code_failed"
        assert event["user_id"] == user.pk
        assert event["reason"] == "incorrect"
        assert event["attempts_left"] == 2
        assert "4321" not in caplog.text

    def test_last_wrong_backup_code_locks_the_account(self, authed_client_token, user, caplog):
        user.set_recovery_pin("1234")
        user.failed_backup_code_attempts = 2
        user.save()

        authed_client_token.post(self.url, data={"recovery_pin": "4321"})

        assert [e["event"] for e in events(caplog)] == ["backup_code_failed", "account_locked"]
        assert events(caplog)[1]["user_id"] == user.pk

    def test_backup_code_against_a_locked_account(self, authed_client_token_v3, user, caplog):
        user.set_recovery_pin("1234")
        user.is_locked = True
        user.save()

        authed_client_token_v3.post(self.url, data={"recovery_pin": "1234"})

        [event] = events(caplog)
        assert (event["event"], event["reason"]) == ("backup_code_failed", "account_locked")

    def test_recovery(self, authed_client_token, user, caplog):
        user.set_recovery_pin("1234")
        user.save()

        response = authed_client_token.post(self.url, data={"recovery_pin": "1234"})

        assert response.status_code == 200
        [record] = [r for r in caplog.records if r.name == LOGGER]
        assert record.security_event["event"] == "account_recovered"
        assert record.security_event["user_id"] == user.pk
        assert record.levelno == logging.INFO
        assert response.json()["password"] not in caplog.text

    def test_wrong_otp(self, session_client, caplog):
        session = ConfigurationSessionFactory()
        device = SessionPhoneDeviceFactory(session=session, phone_number=session.phone_number)
        device.generate_token(valid_secs=600)

        response = session_client(session).post(reverse("confirm_session_otp"), {"otp": "000000x"})

        assert response.status_code == 401
        [event] = events(caplog)
        assert event["event"] == "otp_failed"
        assert event["device"] == "SessionPhoneDevice"
        assert event["reason"] == "incorrect"
        assert event["attempts_left"] == device.verify_attempts_left - 1
        assert "000000x" not in caplog.text

    def test_wrong_otp_in_a_session_names_the_account_on_its_number(self, session_client, user, caplog):
        session = ConfigurationSessionFactory(phone_number=user.phone_number)
        device = SessionPhoneDeviceFactory(session=session, phone_number=session.phone_number)
        device.generate_token(valid_secs=600)

        session_client(session).post(reverse("confirm_session_otp"), {"otp": "000000x"})

        [event] = events(caplog, "otp_failed")
        assert event["user_id"] == user.pk
        assert session.key not in caplog.text

    def test_wrong_otp_in_a_session_with_no_account_has_no_user_id(self, session_client, caplog):
        session = ConfigurationSessionFactory()
        device = SessionPhoneDeviceFactory(session=session, phone_number=session.phone_number)
        device.generate_token(valid_secs=600)

        session_client(session).post(reverse("confirm_session_otp"), {"otp": "000000x"})

        [event] = events(caplog, "otp_failed")
        assert "user_id" not in event


@pytest.mark.django_db
class TestAccountChanges:
    def test_recovery_pin_changed(self, auth_device, user, caplog):
        auth_device.post(reverse("set_recovery_pin"), {"recovery_pin": "9876"})

        [event] = events(caplog)
        assert (event["event"], event["user_id"]) == ("recovery_pin_changed", user.pk)
        assert "9876" not in caplog.text

    def test_password_changed(self, auth_device, user, caplog):
        response = auth_device.post(reverse("change_password"), {"password": "a-Long&Complex-passw0rd"})

        assert response.status_code == 200
        [event] = events(caplog)
        assert (event["event"], event["user_id"]) == ("password_changed", user.pk)
        assert "a-Long&Complex-passw0rd" not in caplog.text

    def test_unlock_names_the_admin_who_did_it(self, client, caplog, django_capture_on_commit_callbacks):
        admin = UserFactory(phone_number="+27821110000", is_staff=True, is_superuser=True)
        locked = UserFactory(phone_number="+27821234567", is_active=False, is_locked=True)
        client.force_login(admin, backend="django.contrib.auth.backends.ModelBackend")

        with django_capture_on_commit_callbacks(execute=True):
            client.post(
                reverse("admin:users_connectuser_unlock"),
                {
                    "phone_number": locked.phone_number.as_e164,
                    "user_id": "",
                    "unlock_user_id": str(locked.pk),
                    "confirm": "Unlock and generate backup code",
                },
            )

        [event] = events(caplog, "account_unlocked")
        assert event["user_id"] == locked.pk
        assert event["actor_id"] == admin.pk

    def test_unlock_from_a_command_has_no_request_fields(self, caplog, django_capture_on_commit_callbacks):
        locked = UserFactory(is_active=False, is_locked=True)

        with django_capture_on_commit_callbacks(execute=True):
            unlock_and_issue_backup_code(locked)

        assert events(caplog) == [{"event": "account_unlocked", "user_id": locked.pk}]

    def test_unlock_rolled_back_is_not_logged(self, caplog, django_capture_on_commit_callbacks):
        locked = UserFactory(is_active=False, is_locked=True)

        with django_capture_on_commit_callbacks(execute=True):
            with pytest.raises(RuntimeError), transaction.atomic():
                unlock_and_issue_backup_code(locked)
                raise RuntimeError("the caller's next write fails")

        assert events(caplog) == []
        locked.refresh_from_db()
        assert locked.is_locked
