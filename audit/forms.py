from django import forms


class AuditSearchForm(forms.Form):
    q = forms.CharField(
        required=False,
        max_length=100,
        widget=forms.TextInput(attrs={
            "class": "form-control",
            "placeholder": "Search user, action or details",
            "type": "search",
        }),
    )
