from django.db import models
from django.conf import settings
from django.db import models

class AuditLog(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='audit_logs'
    )
    action = models.CharField(max_length=255)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    details = models.TextField(blank=True, null=True)

    def __str__(self):
        username = self.user.username if self.user else "Anonymous"
        return f"[{self.timestamp}] {username}: {self.action}"


class FileEventLog(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        related_name='file_events'
    )
    file_path = models.CharField(max_length=512)
    action_type = models.CharField(max_length=50)
    status = models.CharField(max_length=20, default='OK')
    timestamp = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.timestamp} | {self.file_path} [{self.action_type}] - {self.status}"

# Create your models here.
