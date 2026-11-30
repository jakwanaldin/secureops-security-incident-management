from django.contrib import admin

from .models import Incident


@admin.register(Incident)
class IncidentAdmin(admin.ModelAdmin):
    list_display = ("id", "title", "category", "severity", "status", "reporter", "assigned_to", "created_at")
    list_filter = ("status", "severity", "category")
    search_fields = ("title",)
