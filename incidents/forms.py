from django import forms

from accounts.models import User

from .models import Incident


class IncidentReportForm(forms.ModelForm):
    class Meta:
        model = Incident
        fields = ["title", "description", "category", "severity"]
        labels = {"severity": "How serious do you think it is?"}
        widgets = {
            "title": forms.TextInput(attrs={"class": "form-control", "maxlength": 200}),
            "description": forms.Textarea(attrs={"class": "form-control", "rows": 6, "maxlength": 5000}),
            "category": forms.Select(attrs={"class": "form-select"}),
            "severity": forms.Select(attrs={"class": "form-select"}),
        }

    def clean_title(self):
        return self.cleaned_data["title"].strip()


class IncidentTriageForm(forms.ModelForm):
    class Meta:
        model = Incident
        fields = ["category", "severity", "status", "assigned_to", "resolution_notes"]
        widgets = {
            "category": forms.Select(attrs={"class": "form-select"}),
            "severity": forms.Select(attrs={"class": "form-select"}),
            "status": forms.Select(attrs={"class": "form-select"}),
            "assigned_to": forms.Select(attrs={"class": "form-select"}),
            "resolution_notes": forms.Textarea(attrs={"class": "form-control", "rows": 4, "maxlength": 5000}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["assigned_to"].queryset = User.objects.filter(
            role__in=[User.Role.ANALYST, User.Role.ADMIN], is_active=True
        ).order_by("username")
        self.fields["assigned_to"].required = False

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("status") == Incident.Status.RESOLVED and not cleaned.get("resolution_notes", "").strip():
            self.add_error("resolution_notes", "Add resolution notes before marking the incident resolved.")
        return cleaned


class IncidentFilterForm(forms.Form):
    q = forms.CharField(required=False, max_length=100, label="Search")
    status = forms.ChoiceField(required=False, choices=[("", "Any status")] + Incident.Status.choices)
    severity = forms.ChoiceField(required=False, choices=[("", "Any severity")] + Incident.Severity.choices)
    category = forms.ChoiceField(required=False, choices=[("", "Any category")] + Incident.Category.choices)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["q"].widget.attrs.update({"class": "form-control", "placeholder": "Search title or description"})
        for name in ("status", "severity", "category"):
            self.fields[name].widget.attrs["class"] = "form-select"
