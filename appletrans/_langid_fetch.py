"""Fetch the on-device language-identification model data.

The language detector (``appletrans._langid``) is pure Python, but it needs the
trained model parameters to run: the per-script quantized neural-net weights and
the character vocabularies. Those data files are *not* committed to the git repo;
they are downloaded once (from a GitHub release of this project) and verified
against the SHA-256 digests below.

The download is triggered at install time from ``setup.py``. ``ensure_models`` is
also called lazily the first time a detector is constructed, as a safety net for
installs where the setup hook did not run (e.g. when pip installs a prebuilt
wheel). Nothing here phones home at import time or on every call.
"""
import hashlib
import os
import sys
import tempfile
import urllib.request

__all__ = ["ensure_models", "download_models", "models_present", "default_data_dir", "FILES", "BASE_URL"]

# Where the 21 data files are hosted. Override with the APPLETRANS_LANGID_BASE_URL
# environment variable (e.g. to mirror them internally).
BASE_URL = os.environ.get(
    "APPLETRANS_LANGID_BASE_URL",
    "https://github.com/UnBonWhisky/appletrans/releases/download/langid-v1",
).rstrip("/")

# filename -> sha256. These pin the exact bytes the byte-faithful port was
# validated against; a mismatch means a corrupted or wrong file, never "upgrade".
FILES = {
    "ar_quant.espresso.net": "51d189f001a331e4d8b0d417e991e5d340a9d54a7a3be2cf787c0463ad781617",
    "ar_quant.espresso.shape": "576131d0bc735641b8a7d3014f53fbaec4bbd34459cbf2fd8b4a340ba7b12015",
    "ar_quant.espresso.weights": "c74eeabbac70c12ff0c5e3d7b045cbe8fa6eac64e92082e7cc57b851ad8e657b",
    "ar_vocab.dat": "6891ac6cae0dbfef903caaac9436b6847f7f478d1f4b152a7a19339e128c56be",
    "cj_quant.espresso.net": "daf107aa527c63b391446c8fb6a052508e61689418c2d6ab6c3815f363f86673",
    "cj_quant.espresso.shape": "5e7988722f338bf016bd2ba4d7eb2aaaeea737a81d000d557b75e59b8346bd9c",
    "cj_quant.espresso.weights": "6f2403645d5ccb3aeb05621992fc02e04a08b1ca33ee65b6f1e64a68e5d37ec0",
    "cj_vocab.dat": "1c0a5c6a281668e6d89c7afa4e271f238849b2e63c8d6f76aa88ba47036896a0",
    "cyrl_quant.espresso.net": "2711204d1c95986322ce09f61f6b51784e9a8246002d6594f98bb0ef180a3f6e",
    "cyrl_quant.espresso.shape": "e66d8d8b98d7db6b3a5978846795fb262c9f808d478a4ad13aa3d9c55e888b7f",
    "cyrl_quant.espresso.weights": "ae4c66204d434c4c6d4b12546c81d417e24ca5ee8e3e06da15389030e00692c4",
    "cyrl_vocab.dat": "38db2053ddb6375825850ee68461b102558d9bb25390129b69ee694d61078851",
    "devn_quant.espresso.net": "4ce4714f8a3e8af332ebccce25d413853d056e04bf02a19ae78f1ca2ff27fcd4",
    "devn_quant.espresso.shape": "eacb7d7d38de5b36db6aa5de2e5e5ba828f9de4a47abe81042e2f42f16fffae3",
    "devn_quant.espresso.weights": "578b17ac8ec0323cf0bc1373a270196cd5f3b50800e3ba3421637f545cc10155",
    "devn_vocab.dat": "f0638682bc1cd6384670297dde09b5a21da92817f903635644c2a130db9c6f19",
    "latin_quant.espresso.net": "01994e97edeb826e901fdce4b8185a115faaedf1e60e07926987265ff714191c",
    "latin_quant.espresso.shape": "958c55fb203d295e0ee0d4f727e5b10be257a328c177bf4800abbd59430eb6a7",
    "latin_quant.espresso.weights": "295782785226838f6eac1ba3f357fab378133cdce07e8ac98ed725cf5662b7e2",
    "latin_vocab.dat": "d15cfad79582670f489ce7d9c6587a20c50625555b66cfe2d5b8201d6237dedb",
    "version.plist": "8d382c2060bf0644f06932932877a4f63be4e863ef0789907d64b16801503dc8",
}


def default_data_dir():
    """Directory the detector loads from: ``appletrans/_langid_data`` next to this file."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "_langid_data")


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def models_present(dest=None):
    """True iff every model file exists in *dest* with the expected digest."""
    dest = dest or default_data_dir()
    for name, digest in FILES.items():
        p = os.path.join(dest, name)
        if not os.path.isfile(p) or _sha256(p) != digest:
            return False
    return True


def _fetch_one(name, digest, dest, base_url, timeout):
    url = base_url + "/" + name
    req = urllib.request.Request(url, headers={"User-Agent": "appletrans-langid"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
    got = hashlib.sha256(data).hexdigest()
    if got != digest:
        raise RuntimeError(
            "checksum mismatch for %s\n  url:      %s\n  expected: %s\n  got:      %s"
            % (name, url, digest, got)
        )
    fd, tmp = tempfile.mkstemp(prefix=name + ".", suffix=".part", dir=dest)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        # mkstemp creates the file mode 0600; widen it so a non-root user can read
        # data that was installed as root (harmless no-op on Windows).
        try:
            os.chmod(tmp, 0o644)
        except OSError:
            pass
        os.replace(tmp, os.path.join(dest, name))
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def download_models(dest=None, base_url=None, timeout=60, log=None):
    """Download every model file into *dest*, verifying each SHA-256. Overwrites."""
    dest = dest or default_data_dir()
    base_url = (base_url or BASE_URL).rstrip("/")
    log = log or (lambda m: None)
    os.makedirs(dest, exist_ok=True)
    log("appletrans: downloading language-id model data from %s" % base_url)
    for name, digest in FILES.items():
        _fetch_one(name, digest, dest, base_url, timeout)
        log("  ok %s" % name)
    log("appletrans: %d model files ready in %s" % (len(FILES), dest))


def ensure_models(dest=None, base_url=None, timeout=60, log=None):
    """Download the model data if it is missing or does not match the digests."""
    dest = dest or default_data_dir()
    if models_present(dest):
        return dest
    download_models(dest, base_url=base_url, timeout=timeout, log=log)
    return dest


if __name__ == "__main__":
    # `python -m appletrans._langid_fetch` — manual/CI fetch.
    ensure_models(log=lambda m: print(m, file=sys.stderr))
