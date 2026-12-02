from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.core.paginator import Paginator
from django.views.decorators.http import require_POST
from django.http import HttpResponseForbidden
from django.shortcuts import render, get_object_or_404, redirect

from authentication.models import AccessLog, Alert, Report, User
from audit_logs.services import record_alert_event, record_auth_event
from .integrity import verify_integrity
from .reports import build_report_queryset, export_csv, export_pdf
from datetime import date, timedelta
from django.utils import timezone
from authentication.security import secure_login_required


@secure_login_required
def audit_log_list(request):
    user = request.user
    if not (user.role_id and user.role.role_name.lower() == "administrator"):
        return HttpResponseForbidden("Administrator access required.")
    event_page = Paginator(AccessLog.objects.select_related("user", "folder").order_by("-log_id"), 50).get_page(request.GET.get("page"))
    return render(request, "audit_logs/audit_list.html", {
        "event_page": event_page,
        "integrity": verify_integrity(),
    })


def _admin_only(request):
    return bool(request.user.is_authenticated and request.user.role_id and
                request.user.role.role_name.lower() == "administrator")


@secure_login_required
def alert_list(request):
    if not _admin_only(request):
        record_alert_event("admin_access_denied", request, user=request.user,
                           details=f"Denied path: {request.path}", alert_type="admin_access_denied",
                           severity="high", outcome="BLOCKED")
        return HttpResponseForbidden("Administrator access required.")
    status = request.GET.get("status", "open")
    alerts = Alert.objects.select_related("log", "log__user", "resolved_by").order_by("-created_at")
    if status in {"open", "resolved"}:
        alerts = alerts.filter(status=status)
    page = Paginator(alerts, 50).get_page(request.GET.get("page"))
    return render(request, "audit_logs/alerts.html", {"alerts": page, "status_filter": status})


@secure_login_required
@require_POST
def resolve_alert(request, alert_id):
    if not _admin_only(request):
        record_alert_event("admin_access_denied", request, user=request.user,
                           details=f"Denied path: {request.path}", alert_type="admin_access_denied",
                           severity="high", outcome="BLOCKED")
        return HttpResponseForbidden("Administrator access required.")
    alert = get_object_or_404(Alert, pk=alert_id)
    alert.status = "resolved"
    alert.resolved_by = request.user
    alert.save(update_fields=["status", "resolved_by"])
    record_auth_event("alert_resolved", request, request.user, f"Alert id: {alert.pk}")
    messages.success(request, f"Alert #{alert.pk} marked resolved.")
    return redirect("alert_list")


@secure_login_required
def report_view(request):
    if not _admin_only(request):
        record_alert_event("admin_access_denied", request, user=request.user,
                           details=f"Denied path: {request.path}", alert_type="admin_access_denied",
                           severity="high", outcome="BLOCKED")
        return HttpResponseForbidden("Administrator access required.")
    default_from = timezone.localdate() - timedelta(days=30)
    values = request.POST if request.method == "POST" else request.GET
    try:
        date_from = date.fromisoformat(values.get("date_from", default_from.isoformat()))
        date_to = date.fromisoformat(values.get("date_to", timezone.localdate().isoformat()))
        department = values.get("department", "").strip()
        if date_to < date_from:
            raise ValueError("End date must be on or after start date.")
    except (ValueError, TypeError):
        messages.error(request, "Enter a valid date range with the end date on or after the start date.")
        date_from, date_to, department = default_from, timezone.localdate(), ""
    events = build_report_queryset(date_from, date_to, department)
    rows = list(events)
    if request.method == "POST":
        Report.objects.create(generated_by=request.user, date_from=date_from, date_to=date_to,
                              department=department or None)
        record_auth_event("compliance_report_generated", request, request.user,
                          f"{date_from}..{date_to}; department={department or 'all'}; rows={len(rows)}")
        export_format = request.POST.get("format")
        if export_format == "csv":
            return export_csv(rows)
        if export_format == "pdf":
            return export_pdf(rows, date_from, date_to, department)
    return render(request, "audit_logs/report.html", {
        "date_from": date_from, "date_to": date_to, "department": department,
        "events": rows, "event_count": len(rows),
        "blocked_count": sum(row.outcome == "BLOCKED" for row in rows),
        "flagged_count": sum(row.outcome == "FLAGGED" for row in rows),
        "departments": list(User.objects.exclude(department__isnull=True).exclude(department="")
                            .values_list("department", flat=True).distinct().order_by("department")),
    })
