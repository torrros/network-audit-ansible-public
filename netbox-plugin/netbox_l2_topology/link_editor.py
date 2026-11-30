"""Device -> port -> device -> port editor; orientation separate from LLDP evidence."""
import hashlib
from django import forms
from django.db.models import Q
from django.core.exceptions import ValidationError
from dcim.models import Device, Interface
from .models import LogicalLink


class DevicePortLinkForm(forms.ModelForm):
    device_a = forms.ModelChoiceField(queryset=Device.objects.order_by('name'), label='Device A')
    port_a = forms.ModelChoiceField(queryset=Interface.objects.none(), label='Port A')
    device_b = forms.ModelChoiceField(queryset=Device.objects.order_by('name'), label='Device B')
    port_b = forms.ModelChoiceField(queryset=Interface.objects.none(), label='Port B')
    parent_side = forms.ChoiceField(choices=[('', 'Undetermined / not set'), ('a','Device A is parent'), ('b','Device B is parent')], required=False, label='Logical hierarchy')

    class Meta:
        model = LogicalLink
        fields = ('status', 'manual_lock', 'allow_automation', 'notes')
        widgets = {'notes': forms.Textarea(attrs={'rows': 3})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        existing = self.instance.pk is not None
        if existing:
            a, b = self.instance.local_interface, self.instance.remote_interface
            self.fields['device_a'].initial = a.device_id
            self.fields['port_a'].initial = a.pk
            if b:
                self.fields['device_b'].initial = b.device_id
                self.fields['port_b'].initial = b.pk
            if self.instance.parent_device_id:
                self.fields['parent_side'].initial = ('a' if self.instance.parent_device_id == a.device_id else 'b')
            if not b:
                raise ValueError('Existing unresolved endpoints must be reconciled before editing with the device-to-device editor.')
        else:
            self.fields['status'].initial = 'manual'
            self.fields['manual_lock'].initial = True
        for suffix in ('a', 'b'):
            key = 'device_' + suffix
            port = 'port_' + suffix
            dev_id = self.data.get(key) if self.is_bound else self.fields[key].initial
            try:
                dev_id = int(dev_id)
            except (ValueError, TypeError):
                dev_id = None
            if dev_id:
                self.fields[port].queryset = Interface.objects.filter(device_id=dev_id).order_by('name')
        self.fields['device_a'].widget.attrs['data-port-source'] = 'a'
        self.fields['device_b'].widget.attrs['data-port-source'] = 'b'
        self.fields['port_a'].widget.attrs['data-port-select'] = 'a'
        self.fields['port_b'].widget.attrs['data-port-select'] = 'b'

    def clean(self):
        values = super().clean()
        a, b = values.get('device_a'), values.get('device_b')
        pa, pb = values.get('port_a'), values.get('port_b')
        if a and b and a.pk == b.pk:
            self.add_error('device_b', 'Choose two different devices.')
        if a and pa and pa.device_id != a.pk:
            self.add_error('port_a', 'Port A does not belong to device A.')
        if b and pb and pb.device_id != b.pk:
            self.add_error('port_b', 'Port B does not belong to device B.')
        if pa and pb and self.instance.pk and self.instance.protocol != 'manual':
            if {pa.pk, pb.pk} != {self.instance.local_interface_id, self.instance.remote_interface_id}:
                raise ValidationError('Cannot rewire an LLDP-discovered link in this editor. Reconcile observations first.')
        if pa and pb:
            duplicate = LogicalLink.objects.filter(Q(local_interface=pa,remote_interface=pb)|Q(local_interface=pb,remote_interface=pa))
            if self.instance.pk:
                duplicate = duplicate.exclude(pk=self.instance.pk)
            if duplicate.exists():
                raise ValidationError('This pair of interfaces already has a logical link.')
        status = values.get('status')
        if not self.instance.pk and status == 'verified':
            self.add_error('status', 'Reciprocal LLDP verification cannot be set when creating a manual link. Choose Manually approved.')
        if status == 'manual' and not values.get('manual_lock'):
            self.add_error('manual_lock', 'Manual approval requires manual lock to prevent LLDP from overwriting the link.')
        if values.get('allow_automation') and status not in ('verified','manual'):
            self.add_error('allow_automation', 'Automation requires verified or manually approved status.')
        # Populate endpoints before Django ModelForm runs model.clean().
        # These fields are not included directly in the ModelForm.
        if pa and pb:
            self.instance.local_interface = pa
            self.instance.remote_interface = pb
            self.instance.remote_endpoint = None
            self.instance.remote_port = pb.name

            side = values.get('parent_side')
            self.instance.parent_device = (
                a if side == 'a'
                else b if side == 'b'
                else None
            )

        return values

    def save(self, commit=True):
        obj = super().save(commit=False)
        pa, pb = self.cleaned_data['port_a'], self.cleaned_data['port_b']
        obj.local_interface, obj.remote_interface = pa, pb
        obj.remote_endpoint = None
        obj.remote_port = pb.name
        side = self.cleaned_data.get('parent_side')
        obj.parent_device = (self.cleaned_data['device_a'] if side == 'a' else self.cleaned_data['device_b'] if side == 'b' else None)
        if not obj.pk or obj.protocol == 'manual':
            obj.link_key = hashlib.sha256('|'.join(sorted((f'i:{pa.pk}', f'i:{pb.pk}'))).encode()).hexdigest()
        if not obj.pk:
            obj.protocol = 'manual'
        if commit:
            obj.full_clean()
            obj.save()
        return obj
