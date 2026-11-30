from rest_framework.routers import DefaultRouter
from django.urls import path
from ..collection_views import claim_collection, finish_collection
from .. import execution_views, onboarding_views
from .views import ConfigSnapshotViewSet, EndpointViewSet, LinkViewSet, ObservationViewSet

router = DefaultRouter()
router.register('endpoints', EndpointViewSet, basename='endpoint')
router.register('observations', ObservationViewSet, basename='observation')
router.register('links', LinkViewSet, basename='link')
router.register('config-snapshots', ConfigSnapshotViewSet, basename='config-snapshot')
urlpatterns = router.urls + [
    path('onboarding-queue/claim/', onboarding_views.claim_onboarding, name='onboarding-claim'),
    path('onboarding-queue/<int:pk>/progress/', onboarding_views.progress_onboarding, name='onboarding-progress'),
    path('onboarding-queue/<int:pk>/finish/', onboarding_views.finish_onboarding, name='onboarding-finish'),
    path('execution-queue/claim/', execution_views.claim, name='execution-claim'),
    path('execution-queue/<int:pk>/progress/', execution_views.progress, name='execution-progress'),
    path('execution-queue/<int:pk>/complete/', execution_views.complete, name='execution-complete'),
    path('collection-queue/claim/', claim_collection, name='collection-claim'),
    path('collection-queue/<int:pk>/finish/', finish_collection, name='collection-finish'),
]
