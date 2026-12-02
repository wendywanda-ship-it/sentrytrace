from django.urls import path

from .views import audit_log_list, alert_list, resolve_alert, report_view

urlpatterns = [
    path("admin/audit/", audit_log_list, name="audit_log_list"),
    path("admin/alerts/", alert_list, name="alert_list"),
    path("admin/alerts/<int:alert_id>/resolve/", resolve_alert, name="resolve_alert"),
    path("admin/reports/", report_view, name="report_view"),
]
