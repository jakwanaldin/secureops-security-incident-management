from django import forms

from accounts.models import User

from .models import Incident, IncidentNote


def check_other_category(form):
    cleaned = form.cleaned_data
    if "other_category" in form.errors:
        return cleaned
    text = cleaned.get("other_category", "").strip()
    if cleaned.get("category") == Incident.Category.OTHER:
        if not text:
            form.add_error("other_category", "Type the category when you choose Other.")
    else:
        text = ""
    cleaned["other_category"] = text
    return cleaned


OTHER_CATEGORY_WIDGET = forms.TextInput(
    attrs={"class": "form-control", "maxlength": 60, "placeholder": "e.g. Suspicious phone call"}
)


class IncidentReportForm(forms.ModelForm):
    class Meta:
        model = Incident
        fields = ["title", "description", "category", "other_category", "severity"]
        labels = {"severity": "How serious do you think it is?", "other_category": "Other category"}
        widgets = {
            "title": forms.TextInput(attrs={"class": "form-control", "maxlength": 200}),
            "description": forms.Textarea(attrs={"class": "form-control", "rows": 6, "maxlength": 5000}),
            "category": forms.Select(attrs={"class": "form-select"}),
            "other_category": OTHER_CATEGORY_WIDGET,
            "severity": forms.Select(attrs={"class": "form-select"}),
        }

    def clean_title(self):
        return self.cleaned_data["title"].strip()

    def clean(self):
        super().clean()
        return check_other_category(self)


class IncidentTriageForm(forms.ModelForm):
    class Meta:
        model = Incident
        fields = ["category", "other_category", "severity", "status", "assigned_to", "resolution_notes"]
        labels = {"other_category": "Other category"}
        widgets = {
            "category": forms.Select(attrs={"class": "form-select"}),
            "other_category": OTHER_CATEGORY_WIDGET,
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
        super().clean()
        cleaned = check_other_category(self)
        if cleaned.get("status") == Incident.Status.RESOLVED and not cleaned.get("resolution_notes", "").strip():
            self.add_error("resolution_notes", "Add resolution notes before marking the incident resolved.")
        return cleaned


class IncidentFilterForm(forms.Form):
    q = forms.CharField(required=False, max_length=100, label="Search")
    status = forms.ChoiceField(required=False, choices=[("", "Any status")] + Incident.Status.choices)
    severity = forms.ChoiceField(required=False, choices=[("", "Any severity")] + Incident.Severity.choices)
    category = forms.ChoiceField(required=False, choices=[("", "Any category")] + Incident.Category.choices)
    unassigned = forms.BooleanField(required=False, label="Unassigned only")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["q"].widget.attrs.update({"class": "form-control", "placeholder": "Search title or description"})
        for name in ("status", "severity", "category"):
            self.fields[name].widget.attrs["class"] = "form-select"


class IncidentNoteForm(forms.ModelForm):
    class Meta:
        model = IncidentNote
        fields = ["body"]
        labels = {"body": "Add a note"}
        widgets = {"body": forms.Textarea(attrs={"class": "form-control", "rows": 3, "maxlength": 2000,
                                                 "placeholder": "Investigation update or extra detail"})}
