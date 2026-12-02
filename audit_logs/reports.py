import csv
from datetime import datetime, time, timedelta
from io import BytesIO, StringIO

from django.http import HttpResponse
from django.utils import timezone

from authentication.models import AccessLog
from authentication.models import Report


def safe_csv_cell(value):
    text = "" if value is None else str(value)
    probe = text.lstrip(" \t\r\n\x00")
    if probe.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def build_report_queryset(date_from, date_to, department=""):
    start = timezone.make_aware(datetime.combine(date_from, time.min))
    end = timezone.make_aware(datetime.combine(date_to + timedelta(days=1), time.min))
    events = AccessLog.objects.filter(event_time__gte=start, event_time__lt=end).select_related("user", "folder")
    if department:
        events = events.filter(user__department__iexact=department)
    return events.order_by("event_time", "log_id")


def export_csv(events):
    stream = StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(["UTC timestamp", "User", "Department", "Event", "Path", "IP address", "Result", "Details"])
    for event in events:
        writer.writerow([safe_csv_cell(event.event_time.isoformat()),
                         safe_csv_cell(event.user.username if event.user else "System/anonymous"),
                         safe_csv_cell(event.user.department if event.user else ""),
                         safe_csv_cell(event.event_type), safe_csv_cell(event.file_path),
                         safe_csv_cell(event.ip_address), safe_csv_cell(event.outcome),
                         safe_csv_cell(event.details)])
    response = HttpResponse(stream.getvalue(), content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = 'attachment; filename="sentrytrace-compliance-report.csv"'
    return response


def export_pdf(events, date_from, date_to, department):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

    output = BytesIO()
    document = SimpleDocTemplate(output, pagesize=landscape(A4), title="SentryTrace Compliance Report")
    styles = getSampleStyleSheet()
    story = [Paragraph("SentryTrace Compliance Report", styles["Title"]),
             Paragraph(f"Date range: {date_from} to {date_to} (UTC) · Department: {department or 'All'}", styles["Normal"]),
             Spacer(1, 12)]
    rows = [["UTC time", "User", "Department", "Event", "Path", "Result"]]
    for event in events:
        rows.append([str(event.event_time), event.user.username if event.user else "System",
                     event.user.department if event.user else "", event.event_type,
                     event.file_path or event.details[:120], event.outcome])
    table = Table(rows, repeatRows=1, colWidths=[120, 80, 90, 130, 220, 65])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#19344f")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), .25, colors.HexColor("#9aacbf")),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#edf2f7")]),
    ]))
    story.append(table)
    document.build(story)
    response = HttpResponse(output.getvalue(), content_type="application/pdf")
    response["Content-Disposition"] = 'attachment; filename="sentrytrace-compliance-report.pdf"'
    return response
