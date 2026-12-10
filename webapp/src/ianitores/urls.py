from django.urls import path
from control import views
from control.enrollment import enroll

urlpatterns = [
    path('administration/daemons/', views.daemons, name='daemons'),
    path('administration/daemons/<uuid:daemon_id>/<str:action>/', views.daemon_action, name='daemon-action'),
    path("administration/daemon/register/", views.daemon_register, name='daemon-register'),
    path("api/enroll/", enroll),
    path("health/", views.health), path("login/", views.sign_in, name="login"), path("logout/", views.sign_out, name="logout"),
    path("", views.instances, name="instances"), path("overview/", views.overview, name="overview"),
    path("instances/new/", views.instance_edit, name="instance-new"),
    path("instances/<uuid:instance_id>/", views.instances, name="instance"),
    path("instances/<uuid:instance_id>/edit/", views.instance_edit, name="instance-edit"),
    path("instances/<uuid:instance_id>/action/<str:action>/", views.instance_action, name="instance-action"),
    path("instances/<uuid:instance_id>/bundle/", views.download_bundle, name="bundle-download"),
    path("instances/<uuid:instance_id>/devices/", views.device_issue, name="device-issue"),
    path("devices/<uuid:device_id>/revoke/", views.device_revoke, name="device-revoke"),
    path("users/", views.users, name="users"), path("users/new/", views.user_edit, name="user-new"),
    path("users/<uuid:user_id>/", views.user_edit, name="user-edit"),
    path("groups/", views.groups, name="groups"), path("groups/new/", views.group_edit, name="group-new"),
    path("groups/<int:group_id>/", views.group_edit, name="group-edit"), path("activity/", views.activity, name="activity"),
    path("administration/", views.administration, name="administration"),
    path("administration/accounts/new/", views.account_edit, name="account-new"),
    path("administration/accounts/<int:account_id>/", views.account_edit, name="account-edit"),
]
