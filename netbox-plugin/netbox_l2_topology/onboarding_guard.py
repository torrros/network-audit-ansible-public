"""Short transaction-level gate shared by UI queues on PostgreSQL.

Exclusive onboarding operations reserve the automation controller globally.
This intentionally favors a simple conservative policy over per-port locking.
The gate is held only while enqueuing; durable job status holds the reservation.
"""
from django.db import connection
from .models import OnboardingJob, CollectionRequest, ExecutionLock

ACTIVE = ('pending', 'running')
EXCLUSIVE = ('import-apply', 'bootstrap-test', 'bootstrap-apply', 'lldp')


def gate():
    # All queue entry points must acquire this before locking device rows.
    with connection.cursor() as cursor:
        cursor.execute('SELECT pg_advisory_xact_lock(%s)', [617380041])


def onboarding_busy():
    return OnboardingJob.objects.filter(operation__in=EXCLUSIVE, status__in=ACTIVE).exists()


def automation_busy():
    return (onboarding_busy() or ExecutionLock.objects.exists()
            or CollectionRequest.objects.filter(status__in=ACTIVE).exists())
