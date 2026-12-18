"""Superuser-only lists of identity data, and the admin functions that change it.

The lists are read-only: nothing is added, changed or deleted through a model form. Changes are admin actions that
go through `identity.services`, which checks them and logs `identity_admin_action`; each action also writes Django's
LogEntry for the rows it changes. A refusal is shown as a message, never an error page. The ledger list also links
to a page that drains the outbox's dead-letter queue (`drain_outbox_dlq_view`), which belongs to no row: it logs
`identity_admin_action` but writes no LogEntry.

Composite IDs get a short slug column, which reads more easily than the full ID. The slug is looked up by the full ID
in `IdentitySlug`, never parsed out of the ID, since PersonalID keeps composite IDs opaque. An ID with no
`IdentitySlug` row shows no slug.
"""

import hashlib
import json
from contextlib import contextmanager

from django.contrib import admin, messages
from django.contrib.admin import helpers
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import OuterRef, Subquery
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.urls import path, reverse
from kombu.exceptions import OperationalError as KombuOperationalError

from . import services, sqs, tasks
from .forms import CaptureValuesForm, DeleteByVaultKeyForm, DeleteReasonForm, ReinstateForm, RevokeForm, StatusForm
from .models import (
    FLAGGED,
    ActionMetadata,
    ActionResult,
    ActionType,
    Application,
    ApplicationMember,
    ApplicationResource,
    IdentityAction,
    IdentityClient,
    IdentitySlug,
    Resource,
    SlugRole,
    SubmissionRejection,
    Tenant,
    TransportKey,
    Vault,
    VaultCommand,
    WithdrawalEvent,
)


def _slug_of(field, role):
    return Subquery(IdentitySlug.objects.filter(full_id=OuterRef(field), role=role).values("slug")[:1])


def _uuid_search(field):
    """Search a UUID column case-insensitively, so a slug pasted in upper case is found. Django's "=" is iexact."""
    return f"={field}"


class ReadOnlyAdmin(admin.ModelAdmin):
    """Shows every field except `hidden_fields`, and changes nothing through its forms. Superusers only."""

    hidden_fields = ()

    def has_identity_admin_permission(self, request):
        """Who may run an identity admin action: `@admin.action(permissions=["identity_admin"])`."""
        return request.user.is_superuser

    def action_page(self, request, queryset, *, title, form_class, apply, form_kwargs=None, confirmation=None):
        """An intermediate page for an action that takes input, as Django's docs describe.

        Shows the form for the selected rows. Once it is valid, shows `confirmation(cleaned_data)`, a list of
        (label, value) pairs, if given; then calls `apply(cleaned_data)` and returns to the list.

        The page posts back the selection as the changelist posted it: the rows ticked, and with "select all", the
        changelist's `select_across`, from which Django rebuilds the filtered queryset. It never posts every row's ID,
        which past `DATA_UPLOAD_MAX_NUMBER_FIELDS` Django would refuse.

        Since "select all" is rebuilt from the changelist's filters on every POST, its confirmation is bound to the
        rows it showed: the page carries their fingerprint, and if the rows have changed by Confirm, nothing is applied
        and the confirmation is shown again for the current rows. An explicit selection is the rows ticked, so it
        can't change.
        """
        # The changelist's POST picks the action. This page's form adds "apply", and its confirmation "confirm".
        form = form_class(request.POST if "apply" in request.POST else None, **(form_kwargs or {}))
        select_across = request.POST.get("select_across") == "1"
        selection = _fingerprint(queryset) if select_across else None
        confirming = None
        if form.is_bound and form.is_valid():
            if confirmation is None or self._confirmed(request, selection):
                apply(form.cleaned_data)
                return None
            confirming = confirmation(form.cleaned_data)
        context = {
            **self.admin_site.each_context(request),
            "title": title,
            "opts": self.model._meta,
            "count": queryset.count(),
            "selected": request.POST.getlist(helpers.ACTION_CHECKBOX_NAME),
            "select_across": select_across,
            "selection": selection,
            "form": form,
            "confirmation": confirming,
            "action": request.POST["action"],
            "action_checkbox_name": helpers.ACTION_CHECKBOX_NAME,
            "changelist_url": reverse(f"admin:identity_{self.model._meta.model_name}_changelist"),
        }
        return TemplateResponse(request, "admin/identity/action_page.html", context)

    def _confirmed(self, request, selection):
        """Whether the admin confirmed these rows: Confirm was pressed, and under "select all", the rows are those its
        page showed. If they have changed, says so, and the confirmation is shown again."""
        if "confirm" not in request.POST:
            return False
        if selection is None or request.POST.get("selection") == selection:
            return True
        self.message_user(
            request,
            "The selection changed since it was reviewed, so nothing was done. Review it again.",
            messages.WARNING,
        )
        return False

    def only_one(self, request, queryset):
        """The one selected row, or None after telling the admin to select one."""
        if queryset.count() == 1:
            return queryset.get()
        self.message_user(request, f"Select one {self.model._meta.verbose_name} for this action.", messages.ERROR)
        return None

    @contextmanager
    def refusal_reported(self, request, obj):
        """Run a change, showing a refusal as a message about `obj` rather than an error page."""
        try:
            yield
        except services.IdentityChangeRefused as refused:
            self.message_user(request, f"{obj}: not changed ({refused.code}).", messages.ERROR)

    def has_module_permission(self, request):
        return request.user.is_superuser

    def has_view_permission(self, request, obj=None):
        return request.user.is_superuser

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    def get_fields(self, request, obj=None):
        opts = self.model._meta
        return [field.name for field in (*opts.fields, *opts.many_to_many) if field.name not in self.hidden_fields]

    def get_readonly_fields(self, request, obj=None):
        return self.get_fields(request, obj)


class VaultKeySlugColumn:
    """A `vault_key_slug` column: the slug the vault key's enrolment reserved."""

    def get_queryset(self, request):
        return super().get_queryset(request).annotate(_vault_key_slug=_slug_of("vault_key", SlugRole.VAULT_KEY))

    @admin.display(description="vault key", ordering="_vault_key_slug")
    def vault_key_slug(self, obj):
        return obj._vault_key_slug


class FlaggedFilter(admin.SimpleListFilter):
    title = "flagged"
    parameter_name = "flagged"

    def lookups(self, request, model_admin):
        return (("yes", "Yes"), ("no", "No"))

    def queryset(self, request, queryset):
        if self.value() == "yes":
            return queryset.filter(FLAGGED)
        if self.value() == "no":
            return queryset.exclude(FLAGGED)
        return queryset


@admin.register(IdentityClient)
class IdentityClientAdmin(ReadOnlyAdmin):
    # The secret is shown once, at creation; its hash is never shown.
    hidden_fields = ("secret_hash",)
    list_display = (
        "name",
        "client_id",
        "environment",
        "active",
        "can_provision",
        "can_manage_members",
        "can_read_results",
        "can_read_withdrawals",
        "created_at",
    )
    list_filter = ("active",)
    search_fields = ("name", "client_id__exact")


@admin.register(Tenant)
class TenantAdmin(ReadOnlyAdmin):
    list_display = ("tenant_id", "name", "external_ref", "created_by", "created_at")
    list_select_related = ("created_by",)
    search_fields = ("tenant_id__exact", "external_ref__exact", "name")


@admin.register(Vault)
class VaultAdmin(ReadOnlyAdmin):
    list_display = ("vault_id", "tenant", "state", "environment", "created_at", "activated_at", "removed_at")
    list_filter = ("state", "environment", "tenant")
    list_select_related = ("tenant",)
    search_fields = ("vault_id__exact",)
    actions = ["retry_create_vault"]

    @admin.action(
        description="Ask again for the keys of vaults still waiting for them", permissions=["identity_admin"]
    )
    def retry_create_vault(self, request, queryset):
        for vault in queryset:
            with self.refusal_reported(request, vault):
                command = services.retry_create_vault(vault, actor=request.user)
                self.log_change(request, vault, f"Queued create_vault again: command {command.command_id}.")
                self.message_user(request, f"{vault}: queued create_vault again.")


@admin.register(TransportKey)
class TransportKeyAdmin(ReadOnlyAdmin):
    list_display = ("kid", "vault", "alg", "published_at", "retired_at", "retire_reason")
    list_filter = (("retired_at", admin.EmptyFieldListFilter), "tenant", "vault")
    list_select_related = ("vault",)
    search_fields = ("kid__exact",)


@admin.register(Resource)
class ResourceAdmin(ReadOnlyAdmin):
    list_display = ("resource_id", "name", "version", "model_sha256", "size", "created_at")
    search_fields = ("resource_id__exact", "name", "model_sha256__exact", "bundle_sha256__exact")


@admin.register(Application)
class ApplicationAdmin(ReadOnlyAdmin):
    list_display = ("application_id", "name", "status", "status_changed_at", "vault", "tenant", "external_ref")
    list_filter = ("status", "tenant", "vault")
    list_select_related = ("vault", "tenant")
    search_fields = ("application_id__exact", "external_ref__exact", "name")
    actions = ["set_status", "set_capture_values", "delete_by_vault_key"]

    @admin.action(description="Set the status: on, draining or off", permissions=["identity_admin"])
    def set_status(self, request, queryset):
        def apply(data):
            for application in queryset:
                with self.refusal_reported(request, application):
                    services.set_application_status(
                        application, data["status"], reason=data["reason"], actor=request.user
                    )
                    message = f"Status set to {data['status']} ({data['reason']}). {data['note']}".strip()
                    self.log_change(request, application, message)
                    self.message_user(request, f"{application}: {data['status']}.")

        return self.action_page(request, queryset, title="Set the status", form_class=StatusForm, apply=apply)

    @admin.action(description="Edit the capture values", permissions=["identity_admin"])
    def set_capture_values(self, request, queryset):
        application = self.only_one(request, queryset)
        if application is None:
            return None

        def apply(data):
            with self.refusal_reported(request, application):
                services.set_capture_values(application, data["modalities"], actor=request.user)
                self.log_change(request, application, "Capture values changed.")
                self.message_user(request, f"{application}: capture values saved.")

        return self.action_page(
            request,
            queryset,
            title="Edit the capture values",
            form_class=CaptureValuesForm,
            form_kwargs={"initial": {"modalities": json.dumps(application.modalities, indent=2)}},
            apply=apply,
        )

    @admin.action(description="Delete a vault entry by its vault key", permissions=["identity_admin"])
    def delete_by_vault_key(self, request, queryset):
        application = self.only_one(request, queryset)
        if application is None:
            return None

        def confirmation(data):
            enrolment = services.enrolment_of(application, data["vault_key"])
            return [
                ("Application", application),
                ("Vault key", data["vault_key"]),
                (
                    "Its enrolment",
                    enrolment
                    or "None in PersonalID's ledger. The vault records the key as deleted, so a later enrolment of "
                    "it is discarded.",
                ),
                ("Reason", data["reason"]),
                ("Undo", "A vault operator can undo this within 72 hours. Admin deletes skip the case check."),
            ]

        def apply(data):
            with self.refusal_reported(request, application):
                change = services.AdminChange(request.user, data["reason"], data["note"])
                command = services.delete_entry(application, data["vault_key"], change)
                self.log_change(request, application, f"Queued delete_entry {command.command_id} ({data['reason']}).")
                self.message_user(request, f"Queued delete_entry {command.command_id}.")

        return self.action_page(
            request,
            queryset,
            title="Delete a vault entry",
            form_class=DeleteByVaultKeyForm,
            form_kwargs={"application": application},
            confirmation=confirmation,
            apply=apply,
        )


@admin.register(ApplicationResource)
class ApplicationResourceAdmin(ReadOnlyAdmin):
    list_display = ("application", "resource", "linked_at")
    list_filter = ("tenant", "vault", "application")
    list_select_related = ("application", "resource")
    search_fields = ("application__application_id__exact", "resource__resource_id__exact")


@admin.register(ApplicationMember)
class ApplicationMemberAdmin(ReadOnlyAdmin):
    list_display = ("uaid", "user", "application", "role", "joined_at", "revoked_at")
    list_filter = (("revoked_at", admin.EmptyFieldListFilter), "tenant", "vault", "application")
    list_select_related = ("user", "application")
    search_fields = ("uaid__exact", "user__username__exact")
    actions = ["revoke", "reinstate"]

    @admin.action(description="Revoke (uploads still accepted for 14 days)", permissions=["identity_admin"])
    def revoke(self, request, queryset):
        def apply(data):
            for member in queryset:
                with self.refusal_reported(request, member):
                    services.revoke_member(member, reason=data["reason"], actor=request.user)
                    self.log_change(request, member, f"Revoked ({data['reason']}).")
                    self.message_user(request, f"{member}: revoked.")

        return self.action_page(request, queryset, title="Revoke members", form_class=RevokeForm, apply=apply)

    @admin.action(description="Reinstate, keeping the uaid", permissions=["identity_admin"])
    def reinstate(self, request, queryset):
        def apply(data):
            for member in queryset:
                with self.refusal_reported(request, member):
                    services.reinstate_member(member, reason=data["reason"], actor=request.user)
                    self.log_change(request, member, f"Reinstated ({data['reason']}).")
                    self.message_user(request, f"{member}: reinstated.")

        return self.action_page(request, queryset, title="Reinstate members", form_class=ReinstateForm, apply=apply)


@admin.register(IdentityAction)
class IdentityActionAdmin(VaultKeySlugColumn, ReadOnlyAdmin):
    list_display = (
        "action_slug",
        "type",
        "state",
        "vault_key_slug",
        "application",
        "submitter",
        "received_at",
        "result_status",
        "result_code",
        "flags",
        "withdrawn_at",
    )
    list_filter = (
        "type",
        "state",
        FlaggedFilter,
        ("withdrawn_at", admin.EmptyFieldListFilter),
        "tenant",
        "vault",
        "application",
    )
    list_select_related = ("application", "submitter")
    # Full IDs, case IDs and consent references match exactly. A slug finds the action that reserved it; for every
    # action on a vault key, search the full key.
    search_fields = (
        "action_id__exact",
        "vault_key__exact",
        "consent_ref__exact",
        "case_id__exact",
        _uuid_search("slugs__slug"),
    )
    ordering = ("-received_at",)
    actions = ["delete_enrolled_vault_keys"]
    change_list_template = "admin/identity/identityaction/change_list.html"

    def get_queryset(self, request):
        return super().get_queryset(request).annotate(_action_slug=_slug_of("action_id", SlugRole.ACTION_ID))

    @admin.display(description="action", ordering="_action_slug")
    def action_slug(self, obj):
        return obj._action_slug

    @admin.action(description="Delete the vault entries these enrolments made", permissions=["identity_admin"])
    def delete_enrolled_vault_keys(self, request, queryset):
        """For a withdrawn consent: search the ledger by consent reference, select the rows, and delete every entry
        enrolled under it, one delete_entry per distinct vault key."""
        enrolments = {}
        for row in queryset.filter(type=ActionType.ENROLL).select_related("application__vault").order_by("pk"):
            enrolments.setdefault((row.application_id, row.vault_key), row)
        if not enrolments:
            self.message_user(request, "None of the selected rows is an enrolment.", messages.ERROR)
            return None

        def confirmation(data):
            consent_refs = sorted({row.consent_ref for row in enrolments.values() if row.consent_ref})
            return [
                ("Vault entries", len(enrolments)),
                ("Consent references", ", ".join(consent_refs) or "none"),
                ("Reason", data["reason"]),
                ("Undo", "A vault operator can undo each within 72 hours. Admin deletes skip the case check."),
            ]

        def apply(data):
            # All or nothing: a refusal for one entry queues none, and the commands are sent once this commits.
            change = services.AdminChange(request.user, data["reason"], data["note"])
            with self.refusal_reported(request, "These enrolments' entries"), transaction.atomic():
                for row in enrolments.values():
                    command = services.delete_entry(row.application, row.vault_key, change)
                    self.log_change(request, row, f"Queued delete_entry {command.command_id} ({data['reason']}).")
                self.message_user(request, f"Queued {len(enrolments)} delete_entry commands.")

        return self.action_page(
            request,
            queryset,
            title="Delete these enrolments' vault entries",
            form_class=DeleteReasonForm,
            confirmation=confirmation,
            apply=apply,
        )

    def get_urls(self):
        drain = path(
            "drain-outbox-dlq/",
            self.admin_site.admin_view(self.drain_outbox_dlq_view),
            name="identity_drain_outbox_dlq",
        )
        return [drain, *super().get_urls()]

    def drain_outbox_dlq_view(self, request):
        """Queue a drain of the outbox's dead-letter queue, once the cause of its messages is fixed. The
        drain logs what it applied and left."""
        if not self.has_identity_admin_permission(request):
            raise PermissionDenied
        configured = sqs.outbox_dlq() is not None
        if request.method == "POST" and configured:
            try:
                tasks.drain_vault_outbox_dlq.delay()
            except KombuOperationalError:
                self.message_user(request, "The drain couldn't be queued: Celery's broker is down.", messages.ERROR)
            else:
                services.log_admin_action("drain_outbox_dlq", request.user)
                self.message_user(
                    request,
                    "The outbox's dead-letter queue is being drained. Messages that still can't be applied stay on "
                    "it, logged as identity_outbox_unapplied; the drain logs how many it applied and left.",
                )
            return redirect("admin:identity_identityaction_changelist")
        context = {
            **self.admin_site.each_context(request),
            "title": "Drain the outbox's dead-letter queue",
            "opts": self.model._meta,
            "configured": configured,
        }
        return TemplateResponse(request, "admin/identity/drain_outbox_dlq.html", context)


@admin.register(IdentitySlug)
class IdentitySlugAdmin(ReadOnlyAdmin):
    list_display = ("slug", "role", "full_id", "action")
    list_filter = ("role",)
    list_select_related = ("action",)
    search_fields = (_uuid_search("slug"), "full_id__exact")


@admin.register(ActionMetadata)
class ActionMetadataAdmin(ReadOnlyAdmin):
    list_display = ("action", "ver")
    list_filter = ("tenant", "vault")
    list_select_related = ("action",)
    search_fields = ("action__action_id__exact",)


@admin.register(ActionResult)
class ActionResultAdmin(ReadOnlyAdmin):
    list_display = ("action", "status", "code", "processed_at", "received_from_vault_at")
    list_filter = ("status", "tenant", "vault")
    list_select_related = ("action",)
    search_fields = ("action__action_id__exact",)


@admin.register(SubmissionRejection)
class SubmissionRejectionAdmin(ReadOnlyAdmin):
    list_display = (
        "received_at",
        "code",
        "flagged",
        "type",
        "user",
        "application",
        "claimed_action_id",
        "flag_sent_at",
    )
    list_filter = ("flagged", "code", "type", "tenant", "vault", "application")
    list_select_related = ("user", "application")
    search_fields = ("claimed_action_id__exact", "related_action_full_id__exact", "user__username__exact")
    ordering = ("-received_at",)


@admin.register(VaultCommand)
class VaultCommandAdmin(ReadOnlyAdmin):
    list_display = (
        "command_id",
        "command",
        "state",
        "vault",
        "issued_by_user",
        "issued_by_client",
        "reason",
        "issued_at",
        "sent_at",
        "acknowledged_at",
    )
    list_filter = ("command", "state", "tenant", "vault")
    list_select_related = ("vault", "issued_by_user", "issued_by_client")
    search_fields = (_uuid_search("command_id"),)
    ordering = ("-issued_at",)


@admin.register(WithdrawalEvent)
class WithdrawalEventAdmin(VaultKeySlugColumn, ReadOnlyAdmin):
    list_display = ("id", "kind", "source", "vault_key_slug", "application", "reason", "occurred_at", "recorded_at")
    list_filter = ("kind", "source", "tenant", "vault", "application")
    list_select_related = ("application",)
    search_fields = ("vault_key__exact",)


def _fingerprint(queryset):
    """A SHA-256 of the sorted primary keys of the rows `queryset` holds, so a confirmation can tell whether they
    have changed."""
    pks = ",".join(str(pk) for pk in queryset.order_by("pk").values_list("pk", flat=True))
    return hashlib.sha256(pks.encode()).hexdigest()
