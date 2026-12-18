"""One command for local identity work: PersonalID, wired to the identity vault's local harness.

From connect-id's root, with its own Postgres and Redis up (`docker compose up -d`, as the README says):

    uv run python -m scripts.identity_local [--vault-dir ../identity-vault] [--port 8000]

It runs until Ctrl-C:
1. the vault's `make up`, from a sibling identity-vault checkout: its Postgres and the moto server, then its
   migrations and self-check, which creates the queues; then `make worker`, the vault's action worker;
2. PersonalID pointed at the vault's queues on the moto server (the DEBUG-only `IDENTITY_SQS_ENDPOINT_URL`), with
   DEBUG on: `migrate`, then `seed_local_identity`, which waits until the vault has published its key;
3. PersonalID itself: `runserver`, and a Celery worker with beat, which drains the vault's outbox.

Ctrl-C stops PersonalID and the vault's worker, and leaves the vault's containers up for the next run. The vault's
worker logs to .identity-local/vault-worker.log and Celery to .identity-local/celery.log. The scripted phone
(`scripts.identity_phone`) talks to it.
"""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from identity.local import PORT

ROOT = Path(__file__).resolve().parent.parent
LOGS = ROOT / ".identity-local"
# The vault's local harness (identity-vault's docker-compose.yml and identity_vault/config.py defaults).
MOTO_ENDPOINT = "http://127.0.0.1:54500"
VAULT_REGION = "eu-west-1"
INBOX_QUEUE = "vault-inbox"
OUTBOX_QUEUE = "vault-outbox"
# moto takes any credentials; these are the vault's compose's placeholders.
LOCAL_CREDENTIALS = {"AWS_ACCESS_KEY_ID": "local", "AWS_SECRET_ACCESS_KEY": "local"}
# Where a developer's own AWS identity can come from, besides the keys LOCAL_CREDENTIALS replaces.
DEVELOPER_AWS_VARIABLES = frozenset({"AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN"})
# The identity app the config names, without which it lists no Applications. Locally nothing checks the
# certificate, so the digest is a placeholder.
LOCAL_CAPTURE_APP = {"package": "com.dimagi.connectid.identity", "cert_sha256": ["0" * 64], "min_version_code": 1}


def local_settings(sqs_client):
    """PersonalID's settings for a local run: DEBUG, the vault's queues as the moto server names them, and the
    identity app the config names."""
    return {
        "DEBUG": "True",
        "IDENTITY_VAULT_ENVIRONMENT": "local",
        "IDENTITY_VAULT_REGION": VAULT_REGION,
        "IDENTITY_SQS_ENDPOINT_URL": MOTO_ENDPOINT,
        "IDENTITY_VAULT_INBOX_URL": sqs_client.get_queue_url(QueueName=INBOX_QUEUE)["QueueUrl"],
        "IDENTITY_VAULT_OUTBOX_URL": sqs_client.get_queue_url(QueueName=OUTBOX_QUEUE)["QueueUrl"],
        "IDENTITY_CAPTURE_APP": json.dumps(LOCAL_CAPTURE_APP),
        **LOCAL_CREDENTIALS,
    }


def moto_client():
    return boto3.client(
        "sqs",
        region_name=VAULT_REGION,
        endpoint_url=MOTO_ENDPOINT,
        aws_access_key_id=LOCAL_CREDENTIALS["AWS_ACCESS_KEY_ID"],
        aws_secret_access_key=LOCAL_CREDENTIALS["AWS_SECRET_ACCESS_KEY"],
    )


def personalid_env():
    """The environment PersonalID's processes run in, and the settings it adds."""
    try:
        settings = local_settings(moto_client())
    except (BotoCoreError, ClientError):
        sys.exit(
            f"The vault's queues ({INBOX_QUEUE}, {OUTBOX_QUEUE}) aren't on its moto server at {MOTO_ENDPOINT}: "
            "check that the vault's `make up` finished, and its compose port and queue names."
        )
    # A developer's AWS profile and session token never reach PersonalID's processes here: they talk only to moto,
    # with its placeholder credentials, and a profile or token could name a real account.
    env = {name: value for name, value in os.environ.items() if name not in DEVELOPER_AWS_VARIABLES}
    return env | settings, settings


def shown(command):
    return " ".join(str(part) for part in command)


def run(*command, **kwargs):
    print("+", shown(command), flush=True)
    subprocess.run(command, check=True, **kwargs)


def start(log_name, *command, **kwargs):
    """A background process in a process group of its own, logging to .identity-local/<log_name>. Its own group
    keeps the terminal's Ctrl-C from it, so `stop` stops it, and everything it started, in order."""
    LOGS.mkdir(exist_ok=True)
    print("+", shown(command), f"> {LOGS.name}/{log_name}", flush=True)
    log = (LOGS / log_name).open("ab")
    return subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, start_new_session=True, **kwargs)


def start_celery(env):
    command = [sys.executable, "-m", "celery", "-A", "connectid.celery_app", "worker", "-B", "-l", "INFO"]
    return start("celery.log", *command, cwd=ROOT, env=env)


def stop(process):
    """Stop a background process and its children as Ctrl-C would, then for good if they don't stop."""
    if process.poll() is not None:
        return
    os.killpg(process.pid, signal.SIGINT)
    try:
        process.wait(timeout=60)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)


def check_tools(vault_dir):
    missing = [tool for tool in ("docker", "make") if shutil.which(tool) is None]
    if missing:
        sys.exit(f"Needs {' and '.join(missing)} on the PATH.")
    if not (vault_dir / "Makefile").is_file() or not (vault_dir / "docker-compose.yml").is_file():
        sys.exit(f"{vault_dir} isn't an identity-vault checkout: give --vault-dir.")


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--vault-dir",
        type=Path,
        default=Path(os.environ.get("IDENTITY_VAULT_DIR", ROOT.parent / "identity-vault")),
        help="An identity-vault checkout ($IDENTITY_VAULT_DIR, or ../identity-vault beside this one).",
    )
    parser.add_argument("--port", type=int, default=PORT, help="runserver's port.")
    return parser.parse_args(argv)


def main(argv=None):
    options = parse_args(argv)
    vault_dir = options.vault_dir.resolve()
    check_tools(vault_dir)
    try:
        run("make", "-C", vault_dir, "up")
    except subprocess.CalledProcessError:
        sys.exit("The vault's `make up` failed: see its output above.")
    background = [start("vault-worker.log", "make", "-C", vault_dir, "worker")]
    try:
        env, settings = personalid_env()
        manage = [sys.executable, ROOT / "manage.py"]
        run(*manage, "migrate", cwd=ROOT, env=env)
        run(*manage, "seed_local_identity", cwd=ROOT, env=env)
        background.append(start_celery(env))
        print("\nPersonalID's identity settings for this run:")
        for name, value in settings.items():
            print(f"  {name}={value}")
        print(
            f"\nPersonalID is at http://localhost:{options.port}/, and the scripted phone talks to it:"
            "\n  uv run python -m scripts.identity_phone config\nCtrl-C stops.\n",
            flush=True,
        )
        run(*manage, "runserver", str(options.port), cwd=ROOT, env=env)
    except subprocess.CalledProcessError as error:
        # Named without the interpreter's path, which every PersonalID step starts with.
        sys.exit(f"{shown(error.cmd[1:])} failed: see its output above.")
    except KeyboardInterrupt:
        pass
    finally:
        for process in reversed(background):
            stop(process)


if __name__ == "__main__":
    main()
