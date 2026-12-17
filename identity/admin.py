"""Read-only, superuser-only lists of identity data (07 §5).

Composite IDs get a short slug column (D5c). The slug is looked up by the full ID in `IdentitySlug`, never parsed
out of the ID (D5a). An ID with no `IdentitySlug` row shows no slug.
"""

from django.contrib import admin
from django.db.models import OuterRef, Subquery

from .models import (
    FLAGGED,
    ActionMetadata,
    ActionResult,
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
    """Shows every field except `hidden_fields`, and changes nothing. Superusers only (07 §5)."""

    hidden_fields = ()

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
    # The secret is shown once, at creation (07 §4.1); its hash is never shown.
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

    def get_queryset(self, request):
        return super().get_queryset(request).annotate(_action_slug=_slug_of("action_id", SlugRole.ACTION_ID))

    @admin.display(description="action", ordering="_action_slug")
    def action_slug(self, obj):
        return obj._action_slug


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
