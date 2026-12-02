"""
URL configuration for sentrytrace project.
"""
from django.contrib import admin
from django.urls import path, include
from django.views.generic import RedirectView

from sentrytrace.views import health_check

urlpatterns = [
    path('', RedirectView.as_view(pattern_name='login', permanent=False), name='home'),
    path('health/', health_check, name='health'),
    path('', include('authentication.urls')),
    path('', include('audit_logs.urls')),
    path('admin/', admin.site.urls),
]
