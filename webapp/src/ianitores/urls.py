from django.urls import path
from control import views, update_views, vpn_logs
from control.enrollment import enroll
from control import credential_views
from control import device_renewal

urlpatterns = [
    path('administration/peer-tokens/', credential_views.peer_tokens, name='peer-tokens'),
    path('administration/https-source/', credential_views.browser_source, name='https-source'),
    path('api/devices/<uuid:device_id>/renewal/challenge/', device_renewal.challenge, name='device-renewal-challenge'),
    path('api/devices/<uuid:device_id>/renewal/<str:intent>/', device_renewal.exchange, name='device-renewal-exchange'),
    path('administration/cas/', credential_views.authorities, name='ca-management'),
    path('administration/cas/<uuid:authority_id>/', credential_views.authority_detail, name='ca-detail'),
    path('administration/credentials/<uuid:credential_id>/<str:action>/', credential_views.credential_action, name='ca-action'),
    path('administration/credential-jobs/<uuid:job_id>/<str:action>/', credential_views.lifecycle_job_action, name='ca-job-action'),
    path('administration/credential-public/<int:generation_id>/<str:kind>/', credential_views.public_download, name='ca-public-download'),
    path('administration/cas/<uuid:authority_id>/configure/', credential_views.authority_configure, name='ca-configure'),
    path('administration/daemons/', views.daemons, name='daemons'),
    path('administration/daemons/updates/', update_views.edit, name='fleet-updates'),
    path('administration/daemons/<uuid:daemon_id>/updates/', update_views.edit, name='daemon-updates'),
    path('administration/daemons/<uuid:daemon_id>/updates/action/', update_views.action, name='update-action'),
    path('administration/daemons/<uuid:daemon_id>/<str:action>/', views.daemon_action, name='daemon-action'),
    path("administration/daemon/register/", views.daemon_register, name='daemon-register'),
    path("api/enroll/", enroll),
    path("health/", views.health), path("login/", views.sign_in, name="login"), path("logout/", views.sign_out, name="logout"),
    path("", views.instances, name="instances"), path("overview/", views.overview, name="overview"),
    path("instances/new/", views.instance_edit, name="instance-new"),
    path("instances/<uuid:instance_id>/", views.instances, name="instance"),
    path("instances/<uuid:instance_id>/logs/", vpn_logs.logs, name="instance-logs"),
    path("instances/<uuid:instance_id>/edit/", views.instance_edit, name="instance-edit"),
    path("instances/<uuid:instance_id>/action/<str:action>/", views.instance_action, name="instance-action"),
    path("instances/<uuid:instance_id>/bundle/", views.download_bundle, name="bundle-download"),
    path("instances/<uuid:instance_id>/devices/", views.device_issue, name="device-issue"),
    path("devices/<uuid:device_id>/revoke/", views.device_revoke, name="device-revoke"),
    path("users/", views.users, name="users"), path("users/new/", views.user_edit, name="user-new"),
    path("users/<uuid:user_id>/", views.user_edit, name="user-edit"),
    path("users/delete/", views.users_delete, name="users-delete"),
    path("groups/", views.groups, name="groups"), path("groups/new/", views.group_edit, name="group-new"),
    path("groups/<int:group_id>/delete/", views.group_delete, name="group-delete"),
    path("groups/<int:group_id>/", views.group_edit, name="group-edit"), path("activity/", views.activity, name="activity"),
    path("administration/", views.administration, name="administration"),
    path("administration/accounts/new/", views.account_edit, name="account-new"),
    path("administration/accounts/<int:account_id>/", views.account_edit, name="account-edit"),
]
