from django.contrib import admin
from django.contrib import admin
from .models import AuditLog, FileEventLog

@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'user', 'action', 'ip_address')
    search_fields = ('action', 'user__username')

    def has_add_permission(self, request): return False
    def has_change_permission(self, request, obj=None): return False
    def has_delete_permission(self, request, obj=None): return False

@admin.register(FileEventLog)
class FileEventLogAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'user', 'file_path', 'action_type', 'status')
    list_filter = ('status', 'action_type')

    def has_add_permission(self, request): return False
    def has_change_permission(self, request, obj=None): return False
    def has_delete_permission(self, request, obj=None): return False
# Register your models here.
