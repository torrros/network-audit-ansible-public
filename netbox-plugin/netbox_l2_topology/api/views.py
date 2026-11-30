from rest_framework.permissions import DjangoModelPermissions, IsAuthenticated
from rest_framework.viewsets import ModelViewSet
from rest_framework.exceptions import ValidationError
from ..models import ConfigSnapshot, DiscoveredEndpoint, LogicalLink, NeighborObservation
from .serializers import ConfigSnapshotSerializer, EndpointSerializer, LinkSerializer, ObservationSerializer


class SecuredViewSet(ModelViewSet):
    # NetBox's configured token/session authentication still applies.
    # Explicit per-model Django permissions; create a dedicated scoped token.
    permission_classes = (IsAuthenticated, DjangoModelPermissions)


class EndpointViewSet(SecuredViewSet):
    serializer_class = EndpointSerializer
    queryset = DiscoveredEndpoint.objects.all()

    def get_queryset(self):
        qs = super().get_queryset()
        key = self.request.query_params.get('identity_key')
        return qs.filter(identity_key=key) if key else qs


class ObservationViewSet(SecuredViewSet):
    serializer_class = ObservationSerializer
    queryset = NeighborObservation.objects.all()

    def get_queryset(self):
        qs = super().get_queryset()
        key = self.request.query_params.get('fingerprint')
        return qs.filter(fingerprint=key) if key else qs


class LinkViewSet(SecuredViewSet):
    serializer_class = LinkSerializer
    queryset = LogicalLink.objects.all()

    def get_queryset(self):
        qs = super().get_queryset()
        key = self.request.query_params.get('link_key')
        return qs.filter(link_key=key) if key else qs

    def perform_update(self, serializer):
        # Sync tool supplies header; prevents it from overwriting manually locked links.
        # A user editing via the UI or a different authorized API client can still change it.
        if self.request.headers.get('X-L2-Automation') == '1' and serializer.instance.manual_lock:
            raise ValidationError('Manual lock: automatic synchronization is forbidden.')
        serializer.save()


from rest_framework import mixins, status
from rest_framework.viewsets import GenericViewSet
from rest_framework.response import Response
from rest_framework.exceptions import PermissionDenied, NotFound
from dcim.models import Device
from .serializers import ConfigIngestSerializer
from ..config_services import ingest_config


class ConfigSnapshotViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, GenericViewSet):
    serializer_class = ConfigSnapshotSerializer
    permission_classes = (IsAuthenticated,)
    queryset = ConfigSnapshot.objects.all()

    def get_queryset(self):
        user = self.request.user
        if not user.has_perm('netbox_l2_topology.view_configsnapshot'):
            raise PermissionDenied()
        qs = super().get_queryset().filter(device__in=Device.objects.restrict(user, 'view'))
        dev = self.request.query_params.get('device_id')
        sha = self.request.query_params.get('source_hash')
        if dev:
            if not dev.isdigit():
                raise ValidationError('Invalid device ID')
            qs = qs.filter(device_id=int(dev))
        if sha:
            qs = qs.filter(source_hash=sha)
        return qs

    def create(self, request):
        user = request.user
        if not (user.has_perm('netbox_l2_topology.add_configsnapshot') and
                user.has_perm('netbox_l2_topology.view_configsnapshot')):
            raise PermissionDenied()
        serializer = ConfigIngestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = dict(serializer.validated_data)
        device = Device.objects.restrict(user, 'view').filter(pk=data.pop('device')).first()
        if device is None:
            raise NotFound()
        from ..platform_registry import capable, model_platform
        if not capable(device, 'collect_config') or model_platform(device) != data['platform']:
            raise ValidationError('Unsupported or mismatched device platform')
        identity = data['normalized']['identity']
        if identity.get('inventory_name') != device.name:
            raise ValidationError('Device identity mismatch')
        if data['platform'] == 'aruba_aoscx' and (
                identity.get('hostname') != device.name or
                identity.get('management_ip') != str(device.primary_ip4.address).split('/')[0]):
            raise ValidationError('AOS-CX device identity mismatch')
        if data['platform'] == 'cisco_ios':
            import re
            host = identity['hostname']
            match = re.match(r'^\(([^()]+)\)', host)
            short = match[1] if match else host.split('.')[0]
            ip = str(device.primary_ip4.address).split('/')[0]
            lines = data['raw_config'].splitlines()
            if (short.casefold() != device.name.casefold()
                    or identity['management_ip'] != ip
                    or identity['model'] != device.device_type.model
                    or [line.rstrip() for line in lines if line.startswith('hostname ')] != ['hostname ' + host]
                    or not any(re.fullmatch(r'\s+ip address ' + re.escape(ip) + r' \d+\.\d+\.\d+\.\d+\s*', line) for line in lines)):
                raise ValidationError('Cisco device identity mismatch')
        try:
            snapshot, created = ingest_config(device=device, **data)
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc
        response = Response(ConfigSnapshotSerializer(snapshot).data,
                            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK)
        response['Cache-Control'] = 'no-store'
        return response
