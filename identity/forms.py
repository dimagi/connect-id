"""Forms for the identity admin actions. A reason is a short code, since it is logged; anything else goes in
a note, which is kept with the change and never logged.

The checks are the services' (`identity.services.check_*`); a form only puts their refusals in friendlier words.
"""

from django import forms
from identity_protocols import encoding

from identity import services
from identity.models import COMPOSITE_ID_LENGTH, NOTE_LENGTH

NOTE_HELP = (
    "Optional. Kept in PersonalID, with the change or in the admin history, never in the security log, and never "
    "sent to the vault."
)


def _refusal_as_error(check, message):
    """A validator that runs a service's check and shows its refusal as `message`."""

    def validate(value):
        try:
            check(value)
        except services.IdentityChangeRefused:
            raise forms.ValidationError(message) from None

    return validate


def reason_code_field():
    return forms.CharField(
        validators=[
            _refusal_as_error(services.check_reason_code, "Use a short code: lowercase letters, digits and _.-")
        ],
        help_text="A short code in lowercase, such as incident or removal_runbook. It is logged, so no free text.",
    )


def note_field():
    return forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={"rows": 3}),
        validators=[_refusal_as_error(services.check_note, f"A note is at most {NOTE_LENGTH} characters.")],
        help_text=NOTE_HELP,
    )


def delete_reason_field():
    return forms.ChoiceField(
        choices=[(reason, reason) for reason in services.DELETE_REASONS], help_text="Why the entry is deleted."
    )


class StatusForm(forms.Form):
    status = forms.ChoiceField(choices=[(status.value, status.label) for status in services.ADMIN_STATUSES])
    reason = reason_code_field()
    note = note_field()


class CaptureValuesForm(forms.Form):
    modalities = forms.CharField(
        widget=forms.Textarea(attrs={"rows": 12, "cols": 80}),
        help_text=(
            "A JSON list with one object per modality: type, actions, mode and hand (left, right or either), and "
            "optionally enrol_strategy and verify_strategy."
        ),
    )

    def clean_modalities(self):
        try:
            modalities = encoding.loads(self.cleaned_data["modalities"])
        except ValueError as error:
            raise forms.ValidationError(f"This isn't strict JSON: {error}.") from None
        try:
            services.check_modalities(modalities)
        except services.IdentityChangeRefused as refused:
            if refused.detail is None:
                raise forms.ValidationError("This must be a JSON list.") from None
            raise forms.ValidationError(
                f"Modality {refused.detail} doesn't match the config schema's modality."
            ) from None
        return modalities


class DeleteByVaultKeyForm(forms.Form):
    vault_key = forms.CharField(
        max_length=COMPOSITE_ID_LENGTH, help_text="The full vault key, as it appears on the case."
    )
    reason = delete_reason_field()
    note = note_field()

    def __init__(self, *args, application, **kwargs):
        super().__init__(*args, **kwargs)
        self.application = application

    def clean_vault_key(self):
        vault_key = self.cleaned_data["vault_key"]
        try:
            services.check_vault_key(self.application, vault_key)
        except services.IdentityChangeRefused as refused:
            raise forms.ValidationError(f"{refused.code}: not a vault key for this Application.") from None
        return vault_key


class DeleteReasonForm(forms.Form):
    reason = delete_reason_field()
    note = note_field()


class RevokeForm(forms.Form):
    reason = reason_code_field()


class ReinstateForm(forms.Form):
    reason = reason_code_field()
