from django.contrib import admin

from .models import AccessRequest


@admin.register(AccessRequest)
class AccessRequestAdmin(admin.ModelAdmin):
    list_display = ("id", "resource", "access_level", "status", "requester", "reviewer", "created_at")
    list_filter = ("status", "access_level")
    search_fields = ("resource",)
