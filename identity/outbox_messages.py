"""The outbox messages PersonalID applies, typed as identity-protocols' outbox schemas define them.

A message is what `parse_message("outbox", …)` returned, so it has every required field. The vault may add fields,
which readers ignore; these types name only the schema's.
"""

from typing import Any, Literal, NotRequired, TypedDict

Status = Literal["ok", "rejected", "error"]


class VaultResult(TypedDict):
    """The vault's result for one action (identity-protocols' result.v1). `type` and `vault_key` are null
    when the vault couldn't read them. Exactly one of `enroll`, `verify` and `delete` comes with an `ok`."""

    ver: Literal[1]
    action_id: str
    type: str | None
    vault_key: str | None
    status: Status
    code: str | None
    processed_at: str
    model_sha256: NotRequired[str]
    enroll: NotRequired[dict[str, Any]]
    verify: NotRequired[dict[str, Any]]
    delete: NotRequired[dict[str, Any]]


class ActionResultMessage(TypedDict):
    ver: Literal[1]
    type: Literal["action_result"]
    action_id: str
    result: VaultResult


class CommandResultMessage(TypedDict):
    """The vault's answer to a command. `result` is the command's own object with an `ok`, and null otherwise."""

    ver: Literal[1]
    type: Literal["command_result"]
    command_id: str
    command: str
    status: Status
    code: str | None
    processed_at: str
    result: dict[str, Any] | None


class TransportKeyPublishedMessage(TypedDict):
    """A vault's new transport key. `signature` is reserved, and null until signed keys' shape is settled."""

    ver: Literal[1]
    type: Literal["transport_key_published"]
    vault_id: str
    kid: str
    alg: Literal["RSA-OAEP-256"]
    public_key: str
    signature: Any
    published_at: str
    command_id: str


class EntryReinstatedMessage(TypedDict):
    """An operator undid a delete. `undone` is the delete's action_id, or its command_id for an admin delete."""

    ver: Literal[1]
    type: Literal["entry_reinstated"]
    vault_id: str
    vault_key: str
    undone: str
    occurred_at: str


class VaultRemovedMessage(TypedDict):
    ver: Literal[1]
    type: Literal["vault_removed"]
    vault_id: str
    removed_at: str
