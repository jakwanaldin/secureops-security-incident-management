from django import forms

from .models import AccessRequest


class AccessRequestForm(forms.ModelForm):
    class Meta:
        model = AccessRequest
        fields = ["resource", "access_level", "reason"]
        labels = {"resource": "System or resource", "reason": "Why do you need it?"}
        widgets = {
            "resource": forms.TextInput(attrs={"class": "form-control", "maxlength": 120,
                                               "placeholder": "e.g. Finance shared drive"}),
            "access_level": forms.Select(attrs={"class": "form-select"}),
            "reason": forms.Textarea(attrs={"class": "form-control", "rows": 4, "maxlength": 2000}),
        }

    def clean_resource(self):
        return self.cleaned_data["resource"].strip()


class ReviewForm(forms.Form):
    DECISIONS = [
        (AccessRequest.Status.APPROVED, "Approve"),
        (AccessRequest.Status.REJECTED, "Reject"),
    ]
    decision = forms.ChoiceField(choices=DECISIONS, widget=forms.RadioSelect)
    comment = forms.CharField(
        required=False,
        max_length=2000,
        widget=forms.Textarea(attrs={"class": "form-control", "rows": 3}),
    )

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("decision") == AccessRequest.Status.REJECTED and not cleaned.get("comment", "").strip():
            self.add_error("comment", "Give a reason when rejecting a request.")
        return cleaned
