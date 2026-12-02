from django.db import transaction

from authentication.models import AccessLog
from authentication.models import Alert


def record_auth_event(action, request, user=None, details="", *, folder=None, path=None, outcome="OK"):
    ip_address = request.META.get("REMOTE_ADDR")
    with transaction.atomic():
        previous = AccessLog.objects.select_for_update().order_by("-log_id").first()
        return AccessLog.objects.create(
            user=user,
            folder=folder,
            event_type=action,
            file_path=path[:512] if path else None,
            ip_address=ip_address or None,
            details=details,
            outcome=outcome,
            prev_hash=previous.entry_hash if previous else "0" * 64,
        )


def record_file_event(request, folder, action, status, path=None):
    log = record_auth_event(
        f"{action}_{status.lower()}", request, request.user,
        folder=folder, path=path or folder.folder_path,
        details=f"Path: {path or folder.folder_path}",
        outcome="OK" if status == "OK" else "BLOCKED",
    )
    if status != "OK":
        Alert.objects.create(log=log, alert_type="unauthorized_access", severity="high")
    return log


def record_alert_event(action, request, *, user=None, details="", alert_type="unauthorized_access", severity="medium", outcome="FLAGGED", folder=None, path=None):
    actor = user if user is not None else getattr(request, "user", None)
    if actor is not None and not getattr(actor, "is_authenticated", False):
        actor = None
    log = record_auth_event(action, request, actor, details,
                            folder=folder, path=path, outcome=outcome)
    Alert.objects.create(log=log, alert_type=alert_type, severity=severity)
    return log


def record_system_event(action, path, details="", *, alert_type="folder_monitor", severity="medium", outcome="FLAGGED", user=None):
    if user is None:
        from authentication.models import User
        user, _ = User.objects.get_or_create(
            username="system-monitor",
            defaults={"email": "system-monitor@localhost", "full_name": "SentryTrace Folder Monitor",
                      "staff_id": "SYSTEM-MONITOR", "status": "active"},
        )
    if not user.password or user.has_usable_password():
            user.set_unusable_password()
            user.save(update_fields=["password"])
    previous = AccessLog.objects.order_by("-log_id").first()
    log = AccessLog.objects.create(
        user=user, event_type=action, file_path=path[:512] if path else None, details=details,
        outcome=outcome, prev_hash=previous.entry_hash if previous else "0" * 64,
    )
    Alert.objects.create(log=log, alert_type=alert_type, severity=severity)
    return log
