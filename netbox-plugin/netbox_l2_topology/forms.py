import hashlib
from django import forms
from dcim.models import Interface
from .models import LogicalLink


class LogicalLinkForm(forms.ModelForm):
    class Meta:
        model = LogicalLink
        fields = ('local_interface', 'remote_interface', 'remote_endpoint', 'remote_port',
                  'status', 'manual_lock', 'allow_automation', 'notes')
        widgets = {'notes': forms.Textarea(attrs={'rows': 3})}

    def clean(self):
        data = super().clean()
        if bool(data.get('remote_interface')) == bool(data.get('remote_endpoint')):
            raise forms.ValidationError('Select a remote interface OR an unknown endpoint.')
        if data.get('allow_automation') and data.get('status') not in {'verified', 'manual'}:
            raise forms.ValidationError('Automation requires verified/manual status.')
        if data.get('allow_automation') and data.get('status') == 'manual' and not data.get('manual_lock'):
            raise forms.ValidationError('Manually approved automation requires a manual lock.')
        return data

    def save(self, commit=True):
        obj = super().save(commit=False)
        if not obj.link_key:
            # Deterministic for a newly created manually specified adjacency.
            a = f'i:{obj.local_interface_id}'
            b = f'i:{obj.remote_interface_id}' if obj.remote_interface_id else f'e:{obj.remote_endpoint_id}:{obj.remote_port}'
            obj.link_key = hashlib.sha256('|'.join(sorted((a, b))).encode()).hexdigest()
        obj.protocol = 'manual' if obj.manual_lock else obj.protocol
        if commit:
            obj.full_clean()
            obj.save()
            self.save_m2m()
        return obj
