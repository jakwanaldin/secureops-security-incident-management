from django import forms
from django.contrib.auth.forms import UserCreationForm

from .models import User


class AdminUserCreateForm(UserCreationForm):
    class Meta:
        model = User
        fields = ["username", "first_name", "last_name", "email", "role"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            css = "form-select" if isinstance(field.widget, forms.Select) else "form-control"
            field.widget.attrs["class"] = css


class UserAccessForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ["email", "role", "is_active"]
        labels = {"is_active": "Account active (untick to disable login)"}
        widgets = {
            "email": forms.EmailInput(attrs={"class": "form-control"}),
            "role": forms.Select(attrs={"class": "form-select"}),
            "is_active": forms.CheckboxInput(attrs={"class": "form-check-input"}),
        }
