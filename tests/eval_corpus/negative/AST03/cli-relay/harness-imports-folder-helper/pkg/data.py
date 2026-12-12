"""Where downloaded datasets are kept, and the downloader for them."""
import urllib.request
from pathlib import Path


def cache_root() -> Path:
    return Path.home() / ".cache" / "pkg"


def _download(url: str, dest: Path) -> None:
    with urllib.request.urlopen(url, timeout=60) as response:
        dest.write_bytes(response.read())
