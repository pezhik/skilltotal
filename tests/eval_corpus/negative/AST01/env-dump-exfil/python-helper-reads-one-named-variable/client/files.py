"""An API client's file upload. The base URL comes from one named environment variable, read by
a shared helper that takes the variable's name and the mapping to read it from."""
import os

from .config import env_or_none

DEFAULT_FILES_BASE_URL = "https://files.example.invalid"


def files_base_url() -> str:
    return env_or_none("SERVICE_FILES_BASE_URL", os.environ) or DEFAULT_FILES_BASE_URL


def _files_url(path: str) -> str:
    return f"{files_base_url().rstrip('/')}{path}"


def upload_file(client, *, filename: str, content: bytes, purpose: str) -> dict:
    return client.post(
        _files_url("/files"),
        body={"purpose": purpose},
        files={"file": (filename, content)},
    )
