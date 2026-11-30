from django.urls import path
from . import views, onboarding_views
from .network_views import NetworkConfigs, VLANExplorer
from .collection_views import request_collection, bulk_collection, collection_status
from . import link_editor_views
from .map_views import TopologyMap
from .automation_views import set_automation
from . import change_plan_views, precheck_views, execution_views
from .delete_link_views import delete_link
from .map_link_views import create_map_link
from .dashboard_views import AuditDashboard
from .layout_views import save_layout, edit_device, toggle_link_visibility

app_name = 'netbox_l2_topology'
urlpatterns = [
    path('', AuditDashboard.as_view(), name='dashboard'),
    path('add-devices/', onboarding_views.add_devices, name='add-devices'),
    path('add-devices/<int:pk>/', onboarding_views.add_devices, name='add-devices-session'),
    path('device-ports/', link_editor_views.DevicePorts.as_view(), name='device-ports'),
    path('links/', views.LinkList.as_view(), name='links'),
    path('map/', TopologyMap.as_view(), name='map'),
    path('map/automation/', set_automation, name='map-automation'),
    path('map/create-link/', create_map_link, name='map-create-link'),
    path('map/save-layout/', save_layout, name='map-save-layout'),
    path('map/device/', edit_device, name='map-edit-device'),
    path('map/link-visibility/', toggle_link_visibility,
         name='map-link-visibility'),
    path('links/delete/', delete_link, name='link-delete'),
    path('links/add/', link_editor_views.LinkCreate.as_view(), name='link-add'),
    path('links/<int:pk>/edit/', link_editor_views.LinkEdit.as_view(), name='link-edit'),
    path('endpoints/', views.EndpointList.as_view(), name='endpoints'),
    path('configs/', views.ConfigList.as_view(), name='configs'),
    path('config-overview/', NetworkConfigs.as_view(), name='config-overview'),
    path('vlan-explorer/', VLANExplorer.as_view(), name='vlan-explorer'),
    path('collect-config/<int:pk>/', request_collection, name='collect-config'),
    path('collect-selected/', bulk_collection, name='collect-selected'),
    path('collection-status/', collection_status, name='collection-status'),
    path('change-plans/', change_plan_views.plan_list, name='change-plans'),
    path('change-plans/save/', change_plan_views.save_plan, name='change-plan-save'),
    path('change-plans/<int:pk>/', change_plan_views.plan_detail, name='change-plan-detail'),
    path('change-plans/<int:pk>/approve/', change_plan_views.approve_plan, name='change-plan-approve'),
    path('change-plans/<int:pk>/execute/', execution_views.enqueue, name='execution-enqueue'),
    path('change-plans/<int:pk>/execution-cancel/', execution_views.cancel_queued, name='execution-cancel'),
    path('change-plans/<int:pk>/execution-status/', execution_views.status, name='execution-status'),
    path('change-plans/<int:pk>/cancel/', change_plan_views.cancel_plan, name='change-plan-cancel'),
    path('change-plans/<int:pk>/precheck/start/', precheck_views.start, name='precheck-start'),
    path('change-plans/<int:pk>/precheck/<int:run_id>/finalize/', precheck_views.finalize, name='precheck-finalize'),
    path('change-plans/<int:pk>/precheck/<int:run_id>/status/', precheck_views.status, name='precheck-status'),
    path('change-plans/<int:pk>/precheck/<int:run_id>/backup/<int:backup_id>/', precheck_views.download_backup, name='precheck-backup'),
]
