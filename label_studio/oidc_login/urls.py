from django.urls import path
from oidc_login import views

urlpatterns = [
    path('auth/oidc/', views.oidc_start, name='oidc-start'),
    path('auth/oidc/callback/', views.oidc_callback, name='oidc-callback'),
    path('user/login/legacy/', views.legacy_login, name='user-login-legacy'),
]
