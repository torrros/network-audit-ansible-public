from rest_framework import serializers
from ..models import ConfigSnapshot, DiscoveredEndpoint, LogicalLink, NeighborObservation


class EndpointSerializer(serializers.ModelSerializer):
    class Meta:
        model = DiscoveredEndpoint
        fields = '__all__'


class ObservationSerializer(serializers.ModelSerializer):
    class Meta:
        model = NeighborObservation
        fields = '__all__'


class LinkSerializer(serializers.ModelSerializer):
    def validate(self, attrs):
        instance = self.instance
        remote_interface = attrs.get('remote_interface', getattr(instance, 'remote_interface', None))
        remote_endpoint = attrs.get('remote_endpoint', getattr(instance, 'remote_endpoint', None))
        if bool(remote_interface) == bool(remote_endpoint):
            raise serializers.ValidationError('Specify exactly one remote interface or discovered endpoint.')
        status = attrs.get('status', getattr(instance, 'status', 'candidate'))
        enabled = attrs.get('allow_automation', getattr(instance, 'allow_automation', False))
        manual = attrs.get('manual_lock', getattr(instance, 'manual_lock', False))
        if enabled and (status not in ('verified', 'manual') or (status == 'manual' and not manual)):
            raise serializers.ValidationError('Only verified or locked manually approved links can allow automation.')
        return attrs

    class Meta:
        model = LogicalLink
        fields = '__all__'


class ConfigSnapshotSerializer(serializers.ModelSerializer):
    raw_available = serializers.SerializerMethodField()

    def get_raw_available(self, obj):
        return bool(obj.raw_config)

    class Meta:
        model = ConfigSnapshot
        fields = ('id', 'device', 'source_hash', 'collected_at', 'parser_schema',
                  'platform', 'normalized', 'created', 'raw_available')
        read_only_fields = fields


class ConfigIngestSerializer(serializers.Serializer):
    device = serializers.IntegerField(min_value=1)
    source_hash = serializers.RegexField(r'\A[0-9a-f]{64}\Z')
    collected_at = serializers.DateTimeField()
    parser_schema = serializers.IntegerField(min_value=1, max_value=3)
    platform = serializers.ChoiceField(choices=['aruba_aoss', 'aruba_aoscx', 'cisco_ios'])
    normalized = serializers.JSONField()
    raw_config = serializers.CharField(write_only=True, trim_whitespace=False, max_length=2000000)

    def validate(self, attrs):
        import hashlib
        from django.utils import timezone
        from datetime import timedelta
        from ..config_schema import validate_normalized

        raw = attrs['raw_config']
        platform, schema = attrs['platform'], attrs['parser_schema']
        normalized = attrs['normalized']
        if not isinstance(normalized, dict) or normalized.get('platform') != platform or normalized.get('schema_version') != schema:
            raise serializers.ValidationError('Snapshot schema/platform mismatch')
        header = 'Running configuration:' if platform == 'aruba_aoss' else 'Current configuration:'
        if platform == 'cisco_ios':
            import re
            lines = raw.splitlines()
            if (not any(re.fullmatch(r'[ \t]*Current configuration[ \t]*:[ \t]*\d+ bytes[ \t]*', line) for line in lines)
                    or not raw.rstrip().endswith('\nend')):
                raise serializers.ValidationError('Incomplete Cisco running configuration')
        elif header not in raw or 'hostname' not in raw:
            raise serializers.ValidationError('Incomplete running configuration')
        if hashlib.sha256(raw.encode('utf-8')).hexdigest() != attrs['source_hash']:
            raise serializers.ValidationError('RAW hash mismatch')
        if attrs['collected_at'] > timezone.now() + timedelta(minutes=5):
            raise serializers.ValidationError('Collection timestamp is in the future')
        try:
            validate_normalized(attrs['normalized'])
        except ValueError as exc:
            raise serializers.ValidationError(str(exc)) from exc
        return attrs
