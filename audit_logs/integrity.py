import hashlib
import os
from pathlib import Path
import tempfile

from authentication.models import AccessLog
from django.conf import settings

GENESIS_HASH = "0" * 64


def verify_integrity(queryset=None, *, check_anchor=True):
    previous = GENESIS_HASH
    checked = 0
    rows = (queryset or AccessLog.objects.all()).order_by("log_id")
    for row in rows.iterator():
        if row.prev_hash != previous:
            return {"valid": False, "checked": checked, "first_bad_id": row.log_id,
                    "reason": "previous hash does not match the prior entry"}
        actual = hashlib.sha256(row.hash_payload().encode("utf-8")).hexdigest()
        if actual != row.entry_hash:
            return {"valid": False, "checked": checked, "first_bad_id": row.log_id,
                    "reason": "entry content does not match its hash"}
        previous = row.entry_hash
        checked += 1
    if queryset is None and check_anchor:
        anchor = read_head()
        last = AccessLog.objects.order_by("-log_id").first()
        current_id = last.log_id if last else 0
        current_hash = last.entry_hash if last else GENESIS_HASH
        if anchor is None and last is not None:
            return {"valid": False, "checked": checked, "first_bad_id": current_id,
                    "reason": "external audit checkpoint is missing; review history before initializing it"}
        if anchor and anchor.get("invalid"):
            return {"valid": False, "checked": checked, "first_bad_id": current_id or 1,
                    "reason": "external audit checkpoint is malformed"}
        if anchor and (int(anchor["log_id"]) != current_id or anchor["entry_hash"] != current_hash):
            mismatch_id = min(int(anchor["log_id"]), current_id) + 1
            return {"valid": False, "checked": checked, "first_bad_id": mismatch_id,
                    "reason": "database head differs from the separately stored audit checkpoint"}
    return {"valid": True, "checked": checked, "first_bad_id": None, "reason": "chain verified"}


def read_head():
    path = Path(settings.AUDIT_HEAD_FILE)
    try:
        log_id, entry_hash = path.read_text(encoding="ascii").strip().split(" ", 1)
        return {"log_id": int(log_id), "entry_hash": entry_hash}
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return {"invalid": True}


def write_current_head(*, force=False):
    last = AccessLog.objects.order_by("-log_id").first()
    log_id = last.log_id if last else 0
    entry_hash = last.entry_hash if last else GENESIS_HASH
    path = Path(settings.AUDIT_HEAD_FILE)
    existing = read_head()
    if existing and existing.get("invalid"):
        raise ValueError("Refusing to replace a malformed forensic checkpoint.")
    if existing is None and AccessLog.objects.count() > 1 and not force:
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=".audit-head-", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="ascii", newline="\n") as stream:
            stream.write(f"{log_id} {entry_hash}\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return {"log_id": log_id, "entry_hash": entry_hash}
