"""Read-only Windows artifact preflight and versioned evidence envelopes."""
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

HEX = re.compile(r"[0-9a-f]{64}\Z")
PROJECT = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
VERSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,63}\Z")
PHASES = ("install", "launch", "upgrade", "uninstall")


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def identifier(value, regex, label):
    if not isinstance(value, str) or not regex.fullmatch(value):
        raise ValueError(f"invalid {label}")
    return value


def digest_stream(stream):
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


def pe_architecture(stream, size):
    stream.seek(0)
    header = stream.read(64)
    if len(header) != 64 or header[:2] != b"MZ":
        return None
    offset = struct.unpack_from("<I", header, 60)[0]
    if offset < 64 or offset > size - 26:
        return None
    stream.seek(offset)
    pe = stream.read(26)
    if pe[:4] != b"PE\0\0":
        return None
    machine, sections = struct.unpack_from("<HH", pe, 4)
    optional_size = struct.unpack_from("<H", pe, 20)[0]
    if not sections or optional_size < 2 or offset + 24 + optional_size + 40 * sections > size:
        return None
    magic = struct.unpack_from("<H", pe, 24)[0]
    return {(0x14C, 0x10B): "x86", (0x8664, 0x20B): "x64", (0xAA64, 0x20B): "arm64"}.get((machine, magic))


def windows_signature(path):
    if sys.platform != "win32":
        return "unavailable"
    # PowerShell receives only a quoted literal path. Do not load or execute the artifact.
    literal = "'" + str(path.resolve()).replace("'", "''") + "'"
    cmd = "Get-AuthenticodeSignature -LiteralPath " + literal + " | ForEach-Object { $_.Status.ToString() }"
    try:
        result = subprocess.run([shutil.which("pwsh.exe") or "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd],
                                capture_output=True, text=True, check=True, timeout=25,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        signature = result.stdout.strip()
        return signature if re.fullmatch(r"[A-Za-z]{1,32}", signature) else "unavailable"
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return "unavailable"


def inspect_artifact(path, project, version, origin_label, expected=None, require_signature=False):
    identifier(project, PROJECT, "project")
    identifier(version, VERSION, "version")
    if expected is not None:
        identifier(expected, HEX, "expected SHA-256")
    if not isinstance(origin_label, str) or not 1 <= len(origin_label) <= 160:
        raise ValueError("source label must contain 1–160 characters")
    path = Path(path)
    if path.suffix.lower() != ".exe" or not path.is_file():
        raise ValueError("provide an existing .exe installer")
    with path.open("rb") as stream:
        size = stream.seek(0, 2)
        sha256 = digest_from_start(stream)
        arch = pe_architecture(stream, size)
    signature = windows_signature(path)
    # Do not attach metadata to a different revision if the file changed while collecting.
    with path.open("rb") as stream:
        if stream.seek(0, 2) != size or digest_from_start(stream) != sha256:
            raise ValueError("artifact changed during inspection")
    state = "not-pinned" if expected is None else "match" if sha256 == expected else "mismatch"
    preflight = "fail" if not arch or state == "mismatch" or (require_signature and signature != "Valid") else (
        "review" if state != "match" or signature != "Valid" else "pass")
    return {"schema": 1, "kind": "preflight", "project": project, "version": version, "source": origin_label,
            "file": path.name, "bytes": size, "sha256": sha256, "hash_status": state, "architecture": arch,
            "authenticode": signature, "verdict": preflight, "captured_at": timestamp()}


def digest_from_start(stream):
    stream.seek(0)
    return digest_stream(stream)


def load_envelope(path):
    with Path(path).open("rb") as stream:
        contents = stream.read(131073)
    if len(contents) > 131072:
        raise ValueError("evidence over 128 KiB")
    value = json.loads(contents)
    if not isinstance(value, dict):
        raise ValueError("evidence must be an object")
    return value


def validate_lifecycle(record):
    if record.get("schema") != 1 or record.get("kind") != "lifecycle":
        raise ValueError("expected a v1 lifecycle receipt")
    for key, regex in (("project", PROJECT), ("version", VERSION), ("sha256", HEX)):
        identifier(record.get(key), regex, key)
    for key in ("run_id", "environment", "captured_at"):
        value = record.get(key)
        if not isinstance(value, str) or not 1 <= len(value) <= 100:
            raise ValueError(f"missing or invalid receipt {key}")
    try:
        if datetime.fromisoformat(record["captured_at"].replace("Z", "+00:00")).tzinfo is None:
            raise ValueError
    except ValueError as exc:
        raise ValueError("receipt timestamp needs a time zone") from exc
    steps = record.get("steps")
    if not isinstance(steps, list) or len(steps) != len(PHASES) or not all(isinstance(s, dict) for s in steps):
        raise ValueError("receipt must report all four phases, including skipped phases")
    if tuple(s.get("phase") for s in steps) != PHASES:
        raise ValueError("receipt phases are missing, repeated, or out of order")
    failed = False
    normalized = []
    for s in steps:
        status, detail = s.get("status"), s.get("detail")
        if status not in ("pass", "fail", "not-run") or not isinstance(detail, str) or not 1 <= len(detail) <= 400:
            raise ValueError("each phase requires a status and evidence detail")
        if failed and status != "not-run":
            raise ValueError("cannot claim later phases after a failed or skipped phase")
        failed = failed or status != "pass"
        normalized.append({"phase": s["phase"], "status": status, "detail": detail})
    result = "fail" if any(s["status"] == "fail" for s in normalized) else ("incomplete" if failed else "pass")
    return {**{k: record[k] for k in ("schema","kind","project","version","sha256","run_id","environment","captured_at")},
            "steps": normalized, "verdict": result}
