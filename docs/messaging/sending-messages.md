# Sending messages to PersonalID users

For a service that sends messages to CommCare users through PersonalID (a "message server", such
as Open Chat Studio). PersonalID relays messages and attachments but cannot read them: the sender
encrypts everything with a key it shares only with the user's phone.

Card messages (`card-html`, a small web page shown in the chat): [card-html.md](card-html.md).

## Terms

| Term | Meaning |
|---|---|
| Message server | A sender registered with PersonalID, with a client id and secret |
| Channel | One user's conversation with one sender: an id, the user's consent, and a channel key |
| Channel key | A random 32-byte AES key, base64, that the sender creates for the channel and serves to the user's phone. PersonalID never sees it |

## Sending: `POST /messaging/create_message/`

HTTP Basic authentication with the message server's client id and secret, as
`multipart/form-data`: a part named `message` holding the JSON below, and one part per file, named
`attachment_0`, `attachment_1`, … in the order of the `attachments` list (the part's own file name
is ignored). The optional header `X-Messaging-Version: 2` makes PersonalID refuse the request if it
does not support this message format.

| JSON field | |
|---|---|
| `channel` | The channel id. The user must have consented |
| `message_id` | A UUID you make once per message. Send the same one when you retry: a repeat is refused with `MESSAGE_ID_ALREADY_EXISTS`, so the user never gets the message twice |
| `content` | The message text, encrypted; markdown allowed. May be left out only when there are attachments. Leave it out rather than encrypting empty text, which is refused |
| `content_legacy_msg` | Optional, encrypted: what apps that cannot show rich messages display instead, such as "Update the app to see this message." Required when there is no `content` |
| `format` | Optional, up to 50 characters: how the app should show the message. See [Formats](#formats) |
| `attachments` | Optional. One `{"name", "type", "size"}` per file: `name` unique within the message, `type` the MIME type, `size` the byte count of the encrypted file |
| `expires_at` | Optional ISO 8601 time in the future. After it, files not yet downloaded are gone |

**Limits:** at most 10 files, each at most 2.5 MiB (2,621,440 bytes) encrypted, 15 MiB in all,
and 16 MiB for the whole request.

**Encryption:** AES-256-GCM with the channel key and a fresh random 12-byte nonce each time. Text
becomes `{"ciphertext", "tag", "nonce"}`, each base64. A file becomes the raw bytes
`nonce + ciphertext + tag`, 28 bytes longer than the plain file.

Only text and file contents are encrypted. PersonalID can read the format, file names, types,
sizes and expiry, so keep anything sensitive out of file names.

### Example (Python)

Uses `requests` and `cryptography`.

```python
import base64, json, mimetypes, os

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_text(key_b64, text):
    nonce = os.urandom(12)
    sealed = AESGCM(base64.b64decode(key_b64)).encrypt(nonce, text.encode("utf-8"), None)
    encode = lambda data: base64.b64encode(data).decode("ascii")
    return {"ciphertext": encode(sealed[:-16]), "tag": encode(sealed[-16:]), "nonce": encode(nonce)}


def encrypt_file(key_b64, data):
    nonce = os.urandom(12)
    return nonce + AESGCM(base64.b64decode(key_b64)).encrypt(nonce, data, None)


def send(personalid_url, client_id, secret, channel_id, key_b64, message_id, text="", legacy=None, files=None,
         format=None):
    """Sends one message. Returns its id.

    message_id: make it once per message (str(uuid.uuid4())) and pass the same one to every retry.
    text may be empty when there are files; legacy is then required.
    files: {attachment name: bytes}.
    """
    files = files or {}
    blobs = {name: encrypt_file(key_b64, data) for name, data in files.items()}
    message = {
        "channel": channel_id,
        "message_id": message_id,
        "attachments": [
            {"name": name, "type": mimetypes.guess_type(name)[0] or "application/octet-stream", "size": len(blob)}
            for name, blob in blobs.items()
        ],
    }
    if text:
        message["content"] = encrypt_text(key_b64, text)
    if legacy:
        message["content_legacy_msg"] = encrypt_text(key_b64, legacy)
    if format:
        message["format"] = format
    parts = {"message": (None, json.dumps(message), "application/json")}
    for index, (name, blob) in enumerate(blobs.items()):
        parts[f"attachment_{index}"] = (name, blob, "application/octet-stream")
    response = requests.post(f"{personalid_url}/messaging/create_message/", files=parts,
                             auth=(client_id, secret), headers={"X-Messaging-Version": "2"}, timeout=60)
    if response.status_code == 400 and response.json().get("errors") == "MESSAGE_ID_ALREADY_EXISTS":
        return message_id  # an earlier attempt got through
    response.raise_for_status()
    return response.json()["message_id"]
```

### Responses

`200` with `{"message_id": "..."}`, or `{"errors": "<CODE>"}`, sometimes with a `detail`:

| Status | Code | Meaning |
|---|---|---|
| 400 | `INVALID_MESSAGE` | The JSON part is missing, malformed, or a field is wrong; see `detail` |
| 400 | `INVALID_MESSAGE_CONTENT` | No `content` and no attachments |
| 400 | `CONTENT_LEGACY_MSG_REQUIRED` | No `content`, so `content_legacy_msg` is required |
| 400 | `TOO_MANY_ATTACHMENTS`, `ATTACHMENT_TOO_LARGE`, `MESSAGE_TOO_LARGE` | Over a limit above |
| 400 | `DUPLICATE_ATTACHMENT_NAME` | Two files share a name |
| 400 | `ATTACHMENT_PARTS_MISMATCH`, `ATTACHMENT_SIZE_MISMATCH` | The file parts do not match the `attachments` list |
| 400 | `INVALID_EXPIRY` | `expires_at` is not in the future |
| 400 | `UNSUPPORTED_VERSION` | `X-Messaging-Version` is newer than this PersonalID supports |
| 400 | `CHANNEL_DOES_NOT_EXIST`, `NO_USER_CONSENT` | No such channel for this sender, or the user has not consented |
| 400 | `MESSAGE_ID_ALREADY_EXISTS` | The `message_id` was used before: on a retry, the earlier attempt got through |
| 403 | `RICH_MESSAGING_DISABLED` | This PersonalID does not accept `create_message` |
| 413 | `REQUEST_TOO_LARGE` | The request is over 16 MiB |

### Delivery

The phone gets the message on its next sync. Files download automatically when the message is
under 7 days old and among the newest 50 in its channel, subject to the user's download setting;
otherwise the user taps to download. A message with files appears once every file has arrived.

## Formats

`format` tells the app how to show the message. A sender cannot tell which app version a user has,
so every rich message should carry `content_legacy_msg` for apps from before rich messaging
(before CommCare 2.66.0).

| `format` | Shown as | Needs CommCare |
|---|---|---|
| none (text only) | The text | Any version |
| none, with files (PersonalID records it as `attachment`), `gallery`, `media-gallery` | The files (images, audio, other files as chips), with the text below | 2.66.0 |
| any other `media-…` value | As `media-gallery` on apps that do not know it; reserved for new layouts of the same files | 2.66.0 |
| `card-html` | An interactive card: [card-html.md](card-html.md) | 2.66.0, on Android 8 or later |
| anything else | "Your Android app needs to be updated to view this message" | Never use an unlisted value |

On CommCare versions before 2.66.0, every message shows `content_legacy_msg` if it
was sent, and `content` otherwise.

Update this table when a CommCare release changes what is supported.
