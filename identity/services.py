"""The changes PersonalID makes to identity data. Admin and management commands call these, so each change is made,
checked and logged one way.

Every check a change needs is made here, and a refusal is always `IdentityChangeRefused`, with a code; callers may
show it in friendlier words.
"""

import uuid

from identity_protocols.errors import ProtocolError

from identity import inbox, tasks


class IdentityChangeRefused(Exception):
    """A change PersonalID won't make. `code` says why. `detail`, when there is one, says where: the step of
    identity-protocols' `parse_id` that refused an ID, or the position of a modality that doesn't match the schema."""

    def __init__(self, code, detail=None):
        super().__init__(code)
        self.code = code
        self.detail = detail


def issue_command(vault_command):
    """Record a command for the vault, and send it once the transaction commits.

    `vault_command` is an unsaved VaultCommand: its vault, command and args, exactly one issuer (`issued_by_user`,
    a PersonalID admin, or `issued_by_client`, an identity client), and optionally a reason code and a note kept
    here and never sent. Refused, before anything is stored, if the vault would refuse the command.
    """
    try:
        inbox.check(inbox.command_message(vault_command))
    except ProtocolError as error:
        raise IdentityChangeRefused(error.code) from None
    vault_command.save()
    tasks.send_on_commit(tasks.send_vault_command, vault_command.pk)
    return vault_command


def queue_flag_notice(rejection):
    """Give a flagged refusal its flag ID, and send its notice once the transaction commits.

    Refused, before the flag ID is given, if the vault would refuse the notice.
    """
    if not rejection.flagged:
        raise IdentityChangeRefused("NOT_FLAGGED")
    if rejection.flag_id is None:
        flag_id = uuid.uuid4()
        try:
            inbox.check(inbox.flag_message(rejection, flag_id))
        except ProtocolError as error:
            raise IdentityChangeRefused(error.code) from None
        rejection.flag_id = flag_id
        rejection.save(update_fields=["flag_id"])
    tasks.send_on_commit(tasks.send_flag_notice, rejection.pk)
