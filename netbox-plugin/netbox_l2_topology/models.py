"""Logical topology data, deliberately independent of NetBox DCIM Cable.

These records describe observed L2 adjacencies, NOT physical cables.
Imported config snapshots represent actual state, never desired state.
"""
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.urls import reverse


class DiscoveredEndpoint(models.Model):
    identity_key = models.CharField(max_length=255, unique=True)
    label = models.CharField(max_length=255)
    management_ip = models.GenericIPAddressField(null=True, blank=True)
    platform_hint = models.CharField(max_length=64, blank=True)
    resolved_device = models.ForeignKey('dcim.Device', null=True, blank=True,
                                        on_delete=models.SET_NULL, related_name='+')
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    manual_lock = models.BooleanField(default=False)
    notes = models.TextField(blank=True)
    created = models.DateTimeField(auto_now_add=True)
    last_updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['label', 'pk']

    def __str__(self):
        return self.label


class NeighborObservation(models.Model):
    """Last known value of one direction of a protocol observation."""
    fingerprint = models.CharField(max_length=64, unique=True)
    source_device = models.ForeignKey('dcim.Device', on_delete=models.CASCADE, related_name='+')
    local_port = models.CharField(max_length=80)
    source_interface = models.ForeignKey('dcim.Interface', null=True, blank=True,
                                         on_delete=models.SET_NULL, related_name='+')
    remote_endpoint = models.ForeignKey(DiscoveredEndpoint, null=True, blank=True,
                                        on_delete=models.SET_NULL, related_name='observations')
    remote_device = models.ForeignKey('dcim.Device', null=True, blank=True,
                                      on_delete=models.SET_NULL, related_name='+')
    remote_port = models.CharField(max_length=120)
    protocol = models.CharField(max_length=12, default='lldp')
    selection = models.CharField(max_length=24, default='candidate')
    source_status = models.CharField(max_length=24, default='current')
    collected_at = models.DateTimeField()
    last_seen = models.DateTimeField()
    context = models.JSONField(default=dict, blank=True)
    created = models.DateTimeField(auto_now_add=True)
    last_updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['source_device_id', 'local_port']
        indexes = [models.Index(fields=['source_device', 'source_status'], name='l2top_obs_status_idx')]

    def __str__(self):
        return f'{self.source_device}:{self.local_port} → {self.remote_endpoint}:{self.remote_port}'


class LogicalLink(models.Model):
    """Effective adjacency: an interface and exactly one remote endpoint/interface.

    A remote device might be an unresolved discovery endpoint; in that case
    remote_interface remains null until separately reconciled.
    """
    STATUS_CHOICES = [
        ('candidate', 'One-way candidate'),
        ('verified', 'Reciprocally observed'),
        ('manual', 'Manually approved'),
        ('stale', 'Not observed in recent complete scan'),
        ('conflict', 'Conflicting observations'),
        ('disabled', 'Excluded from path planning'),
    ]
    link_key = models.CharField(max_length=64, unique=True)
    local_interface = models.ForeignKey('dcim.Interface', on_delete=models.PROTECT, related_name='+')
    remote_interface = models.ForeignKey('dcim.Interface', null=True, blank=True,
                                         on_delete=models.PROTECT, related_name='+')
    remote_endpoint = models.ForeignKey(DiscoveredEndpoint, null=True, blank=True,
                                        on_delete=models.PROTECT, related_name='logical_links')
    remote_port = models.CharField(max_length=120, blank=True)
    parent_device = models.ForeignKey('dcim.Device', null=True, blank=True, on_delete=models.SET_NULL, related_name='+', help_text='Logical parent device, independent of LLDP verification status.')
    protocol = models.CharField(max_length=12, default='lldp')
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default='candidate')
    manual_lock = models.BooleanField(default=False)
    allow_automation = models.BooleanField(default=False)
    last_seen = models.DateTimeField(null=True, blank=True)
    notes = models.TextField(blank=True)
    created = models.DateTimeField(auto_now_add=True)
    last_updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['local_interface_id', 'remote_port']
        indexes = [models.Index(fields=['status', 'manual_lock'], name='l2top_link_state_idx')]

    def clean(self):
        if bool(self.remote_interface_id) == bool(self.remote_endpoint_id):
            raise ValidationError('Exactly one of remote_interface or remote_endpoint must be set.')
        if self.parent_device_id and self.remote_interface_id and self.parent_device_id not in {self.local_interface.device_id, self.remote_interface.device_id}:
            raise ValidationError('Parent device must be one of the link endpoints.')
        if self.remote_interface_id and self.remote_interface_id == self.local_interface_id:
            raise ValidationError('A logical link cannot connect an interface to itself.')
        if self.allow_automation and self.status not in {'verified', 'manual'}:
            raise ValidationError('Automation requires verified or manually approved status.')
        if self.allow_automation and self.status == 'manual' and not self.manual_lock:
            raise ValidationError('Manual approval for automation requires a manual lock.')

    def get_absolute_url(self):
        return reverse('plugins:netbox_l2_topology:link-edit', kwargs={'pk': self.pk})

    def __str__(self):
        b = self.remote_interface or f'{self.remote_endpoint}:{self.remote_port}'
        return f'{self.local_interface} ↔ {b}'


class ConfigSnapshot(models.Model):
    """Observed configuration revision; Original RAW and normalized JSON are stored separately."""
    device = models.ForeignKey('dcim.Device', on_delete=models.PROTECT, related_name='+')
    source_hash = models.CharField(max_length=64)
    collected_at = models.DateTimeField()
    parser_schema = models.PositiveSmallIntegerField(default=1)
    platform = models.CharField(max_length=48, default='aruba_aoss')
    normalized = models.JSONField(default=dict)
    raw_config = models.TextField(blank=True, default='', editable=False)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-collected_at', '-pk']
        permissions = [('view_raw_config', 'Can view original switch configuration')]
        indexes = [models.Index(fields=['device', '-collected_at'], name='l2top_cfg_device_date_idx')]

    def __str__(self):
        return f'{self.device} config {self.collected_at:%Y-%m-%d %H:%M:%S}'


class TopologyNodePlacement(models.Model):
    """Saved device position and visibility for a topology view."""

    device = models.ForeignKey(
        'dcim.Device',
        on_delete=models.CASCADE,
        related_name='+',
    )

    # 'all' or 'site:<site_id>'
    scope = models.CharField(max_length=64, default='all')

    x = models.PositiveIntegerField(default=0)
    y = models.PositiveIntegerField(default=0)

    # Keep a manually added device visible without LLDP.
    pinned = models.BooleanField(default=False)

    # Hide a device without deleting it from NetBox.
    hidden = models.BooleanField(default=False)

    last_updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['scope', 'device_id']
        constraints = [
            models.UniqueConstraint(
                fields=['device', 'scope'],
                name='l2top_node_view_uniq',
            ),
        ]

    def __str__(self):
        return f'{self.device} ({self.scope})'


class TopologyHiddenLink(models.Model):
    """Persistent map visibility override independent of LLDP imports."""

    link_key = models.CharField(max_length=64, unique=True)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['link_key']

    def __str__(self):
        return self.link_key


class CollectionRequest(models.Model):
    """Single-device read-only collection requested from the UI."""
    STATES = [('pending', 'Queued'), ('running', 'Running'),
              ('succeeded', 'Succeeded'), ('failed', 'Failed')]
    device = models.ForeignKey('dcim.Device', on_delete=models.CASCADE, related_name='+')
    requested_by = models.CharField(max_length=150)
    status = models.CharField(max_length=12, choices=STATES, default='pending')
    claim_token = models.CharField(max_length=36, blank=True, default='', editable=False)
    requested_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    result = models.CharField(max_length=80, blank=True, default='')

    class Meta:
        ordering = ['-requested_at', '-pk']
        constraints = [models.UniqueConstraint(fields=['device'],
            condition=models.Q(status__in=['pending', 'running']), name='l2top_collect_one_active')]
        indexes = [models.Index(fields=['status', 'requested_at'], name='l2top_collect_queue_idx')]


class ChangePlan(models.Model):
    """Stored, immutable-by-UI preview and approval; not an execution request."""
    STATES = [('draft', 'Draft'), ('approved', 'Approved'), ('cancelled', 'Cancelled')]
    preview_id = models.UUIDField(unique=True, editable=False)
    vlan = models.PositiveSmallIntegerField()
    status = models.CharField(max_length=12, choices=STATES, default='draft')
    payload = models.JSONField(editable=False)
    digest = models.CharField(max_length=64, editable=False)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name='+')
    created_at = models.DateTimeField(auto_now_add=True)
    approved_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True, related_name='+')
    approved_at = models.DateTimeField(null=True, blank=True)
    cancelled_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True, blank=True, related_name='+')
    cancelled_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at', '-pk']
        permissions = [('approve_changeplan', 'Can approve change plans')]
        indexes = [models.Index(fields=['status', '-created_at'], name='l2top_plan_status_date_idx')]

    def __str__(self):
        return f'Change plan #{self.pk} · VLAN {self.vlan}'


class PrecheckRun(models.Model):
    """Read-only verification attempt, separate from approval and execution."""
    STATES = [('pending', 'Collecting / awaiting validation'),
              ('passed', 'Pre-check passed'), ('blocked', 'Blocked')]
    plan = models.ForeignKey(ChangePlan, on_delete=models.PROTECT, related_name='prechecks')
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name='+')
    status = models.CharField(max_length=12, choices=STATES, default='pending')
    created_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    errors = models.JSONField(default=list)
    warnings = models.JSONField(default=list)

    class Meta:
        ordering = ['-created_at', '-pk']
        constraints = [models.UniqueConstraint(fields=['plan'], condition=models.Q(status='pending'),
                                               name='l2top_precheck_one_pending')]


class ChangePlanBackup(models.Model):
    """Independent copy captured at completion of the exact collection job."""
    run = models.ForeignKey(PrecheckRun, on_delete=models.PROTECT, related_name='backups')
    device = models.ForeignKey('dcim.Device', on_delete=models.PROTECT, related_name='+')
    job = models.OneToOneField(CollectionRequest, on_delete=models.PROTECT, related_name='plan_backup')
    expected_hash = models.CharField(max_length=64)
    snapshot_id = models.PositiveBigIntegerField(null=True, blank=True)
    source_hash = models.CharField(max_length=64, blank=True, default='')
    collected_at = models.DateTimeField(null=True, blank=True)
    parser_schema = models.PositiveSmallIntegerField(null=True, blank=True)
    platform = models.CharField(max_length=48, blank=True, default='')
    normalized = models.JSONField(default=dict, editable=False)
    raw_config = models.TextField(blank=True, default='', editable=False)
    captured_at = models.DateTimeField(null=True, blank=True)
    error = models.CharField(max_length=100, blank=True, default='')

    class Meta:
        ordering = ['device_id']
        constraints = [models.UniqueConstraint(fields=['run', 'device'], name='l2top_precheck_device_uniq')]


class ExecutionRun(models.Model):
    """One explicit execution attempt; no automatic retry after a worker claim."""
    STATES = [(v, v.title()) for v in ('queued', 'preflight', 'applying', 'verifying',
              'saving', 'syncing', 'checked', 'succeeded', 'blocked', 'partial')]
    plan = models.ForeignKey(ChangePlan, on_delete=models.PROTECT, related_name='executions')
    precheck = models.OneToOneField(PrecheckRun, on_delete=models.PROTECT, related_name='execution')
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name='+')
    status = models.CharField(max_length=12, choices=STATES, default='queued')
    mode = models.CharField(max_length=8, default='', blank=True)
    claim_token = models.CharField(max_length=36, blank=True, default='', editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    events = models.JSONField(default=list)
    write_started = models.BooleanField(default=False)
    rollback_of = models.ForeignKey('self', on_delete=models.PROTECT, null=True, blank=True,
                                    related_name='rollbacks', editable=False)
    post_state = models.JSONField(default=dict, editable=False)

    class Meta:
        ordering = ['-created_at', '-pk']
        permissions = [('execute_changeplan', 'Can execute approved change plans')]


class ExecutionLock(models.Model):
    """Persistent reservation of every route device, retained on uncertain writes."""
    device = models.OneToOneField('dcim.Device', on_delete=models.PROTECT, related_name='+')
    run = models.ForeignKey(ExecutionRun, on_delete=models.PROTECT, related_name='locks')


class OnboardingSession(models.Model):
    """One administrator's explicit set of management addresses."""
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name='+')
    addresses = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at', '-pk']


class OnboardingJob(models.Model):
    """A fixed onboarding operation; workers never receive shell commands."""
    STATES = [(s, s.title()) for s in ('pending', 'running', 'succeeded', 'failed')]
    session = models.ForeignKey(OnboardingSession, on_delete=models.PROTECT, related_name='jobs')
    operation = models.CharField(max_length=24, choices=[('discovery', 'Discovery'), ('import-preview', 'Import preview'), ('import-apply', 'Import apply'), ('bootstrap-test', 'SSH test'), ('bootstrap-apply', 'SSH bootstrap'), ('configs', 'Config collection'), ('lldp', 'LLDP collection & sync')])
    status = models.CharField(max_length=12, choices=STATES, default='pending')
    claim_token = models.CharField(max_length=36, blank=True, default='', editable=False)
    parameters = models.JSONField(default=dict, editable=False)
    result = models.JSONField(default=dict, editable=False)
    requested_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-requested_at', '-pk']
        constraints = [models.UniqueConstraint(fields=['session'],
            condition=models.Q(status__in=['pending', 'running']), name='l2top_onboard_one_active')]
        indexes = [models.Index(fields=['status', 'requested_at'], name='l2top_onboard_queue_idx')]
