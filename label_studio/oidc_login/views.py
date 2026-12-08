"""OIDC login routes: authorization-code start and callback, plus the superuser emergency password route."""

import logging
import time
from typing import Any, Dict, Optional
from urllib.parse import quote

from authlib.common.errors import AuthlibBaseError
from core.feature_flags import flag_set
from core.utils.common import load_func
from django.conf import settings
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext_lazy as _
from django.views.decorators.http import require_GET, require_http_methods
from joserfc.errors import JoseError
from oidc_login.client import get_client
from oidc_login.config import get_config
from oidc_login.resolver import LoginRefused, resolve_user
from organizations.models import Organization
from requests import RequestException
from users.forms import INVALID_USER_ERROR
from users.functions import login
from users.models import User
from users.step_up import mark_federated_login, record_step_up

logger = logging.getLogger(__name__)

NEXT_SESSION_KEY = 'oidc_next'
REAUTH_SESSION_KEY = 'oidc_reauth_started_at'
# Tolerated clock skew between the IdP and Label Studio when comparing auth_time to the reauth start.
REAUTH_CLOCK_SKEW_SECONDS = 60
PROVIDER_ERROR = 'provider_error'
LOGIN_BACKEND = 'django.contrib.auth.backends.ModelBackend'
NEW_UI_LOGIN_FLAG = 'fflag_feat_front_lsdv_e_297_increase_oss_to_enterprise_adoption_short'

# authlib raises OAuthError (and subclasses such as MismatchingStateError) for protocol failures, joserfc errors
# for a bad ID-token signature, and requests errors when the provider cannot be reached.
_PROVIDER_FAILURES = (AuthlibBaseError, JoseError, RequestException)

REFUSAL_MESSAGES = {
    'not_in_group': _('Your account is not a member of the group allowed to use Label Studio.'),
    'missing_subject': _('The sign-in provider did not return an account identifier.'),
    'missing_email': _('The sign-in provider did not return an email address for your account.'),
    'unverified_email': _(
        'An account with your email already exists, but the provider did not confirm your email. '
        'Ask an administrator to link your account.'
    ),
    'privileged_account': _(
        'An administrator account with your email already exists and cannot be linked automatically. '
        'Ask an administrator to link your account.'
    ),
    'identity_conflict': _('Your account is already linked to a different identity. Ask an administrator for help.'),
    'inactive': _('Your account is disabled. Ask an administrator for help.'),
    'invalid_profile': _(
        'The sign-in provider returned account details Label Studio cannot store. Ask an administrator for help.'
    ),
    'no_organization': _('Your account could not be added to an organization. Ask an administrator for help.'),
    PROVIDER_ERROR: _('We could not complete the sign-in with your provider. Please try again.'),
}
GENERIC_MESSAGE = REFUSAL_MESSAGES[PROVIDER_ERROR]


def _ensure_enabled() -> None:
    if not settings.OIDC_ENABLED:
        raise Http404()


def _safe_next(request: HttpRequest, next_url: Optional[str]) -> str:
    if next_url and url_has_allowed_host_and_scheme(
        url=next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return next_url
    return reverse('main')


def _callback_uri(request: HttpRequest) -> str:
    path = reverse('oidc-callback')
    if settings.HOSTNAME:
        return settings.HOSTNAME.rstrip('/') + path
    return request.build_absolute_uri(path)


def render_refusal(request: HttpRequest, code: str) -> HttpResponse:
    """Render the 403 page explaining why the OIDC login was refused."""
    logger.warning('OIDC login refused: code=%s', code)
    message = REFUSAL_MESSAGES.get(code, GENERIC_MESSAGE)
    context = {'message': message, 'provider_name': settings.OIDC_PROVIDER_NAME}
    return render(request, 'oidc_login/refused.html', context, status=403)


@require_GET
def oidc_start(request: HttpRequest) -> HttpResponse:
    """Redirect to the provider; authlib keeps state, nonce and the PKCE verifier in the session."""
    _ensure_enabled()
    next_url = _safe_next(request, request.GET.get('next'))
    if request.user.is_authenticated:
        return redirect(next_url)

    request.session[NEXT_SESSION_KEY] = next_url
    extra_params: Dict[str, Any] = {}
    if request.GET.get('reauth') == '1':
        # Step-up (users/step_up.py): ask the IdP to check credentials again instead of reusing its session.
        extra_params = {'prompt': 'login', 'max_age': 0}
        request.session[REAUTH_SESSION_KEY] = int(time.time())
    else:
        request.session.pop(REAUTH_SESSION_KEY, None)
    try:
        return get_client().authorize_redirect(request, _callback_uri(request), **extra_params)
    except _PROVIDER_FAILURES as exc:
        logger.warning('OIDC: could not start the login: %s', type(exc).__name__)
        return render_refusal(request, PROVIDER_ERROR)


@require_GET
def oidc_callback(request: HttpRequest) -> HttpResponse:
    """Validate the provider response, resolve the local user and open a session."""
    _ensure_enabled()
    next_url = _safe_next(request, request.session.pop(NEXT_SESSION_KEY, None))
    # Popped first so that no exit path (refusal, provider error, success) leaves it behind.
    reauth_started_at = request.session.pop(REAUTH_SESSION_KEY, None)

    provider_error = request.GET.get('error')
    if provider_error:
        logger.warning('OIDC: provider returned error=%r', provider_error[:64])
        return render_refusal(request, PROVIDER_ERROR)

    try:
        token = get_client().authorize_access_token(request)
    except _PROVIDER_FAILURES as exc:
        logger.warning('OIDC: token exchange or ID token validation failed: %s', type(exc).__name__)
        return render_refusal(request, PROVIDER_ERROR)

    claims = token.get('userinfo')
    if not claims:
        logger.warning('OIDC: token response carried no validated ID token claims')
        return render_refusal(request, PROVIDER_ERROR)

    try:
        user = resolve_user(claims, get_config())
        _ensure_active_organization(user)
    except LoginRefused as exc:
        return render_refusal(request, exc.code)

    # The IdP may have reused its own session: the sign-in is a step-up only when verified below.
    mark_federated_login(request)
    login(request, user, backend=LOGIN_BACKEND)
    if _idp_rechecked_credentials(claims, reauth_started_at):
        record_step_up(request)
    else:
        logger.info('OIDC: sign-in not recorded as a step-up (reauth requested: %s)', reauth_started_at is not None)
    return redirect(next_url)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _idp_rechecked_credentials(claims: Dict[str, Any], reauth_started_at: Any) -> bool:
    """Fail closed: True only for a reauth request whose validated ID token shows a sign-in after it started."""
    if not _is_int(reauth_started_at):
        return False
    auth_time = claims.get('auth_time')
    if not _is_int(auth_time):
        return False
    return auth_time >= reauth_started_at - REAUTH_CLOCK_SKEW_SECONDS


def _ensure_active_organization(user: User) -> None:
    """Mirror `user_login`: a returning user without an active organization gets their membership's one."""
    if user.active_organization_id:
        return
    try:
        organization = Organization.find_by_user(user)
    except ValueError:
        raise LoginRefused('no_organization') from None
    user.active_organization_id = organization.pk
    user.save(update_fields=['active_organization'])


@require_http_methods(['GET', 'POST'])
def legacy_login(request: HttpRequest) -> HttpResponse:
    """Emergency password login while OIDC is on; ``PasswordGuardBackend`` admits only superusers here."""
    _ensure_enabled()
    if not get_config().legacy_login:
        raise Http404()
    next_url = _safe_next(request, request.GET.get('next'))
    if request.user.is_authenticated:
        return redirect(next_url)

    login_form = load_func(settings.USER_LOGIN_FORM)
    form = login_form()
    if request.method == 'POST':
        form = login_form(request.POST)
        if form.is_valid() and _is_superuser(form.cleaned_data.get('user')):
            return _open_legacy_session(request, form.cleaned_data, next_url)
        if not form.errors:
            # A custom USER_AUTH or login form may bypass PasswordGuardBackend: same generic error, no session
            form.add_error(None, INVALID_USER_ERROR)
        logger.info('Legacy password login refused')

    template = 'users/new-ui/user_login.html' if flag_set(NEW_UI_LOGIN_FLAG) else 'users/user_login.html'
    context = {
        'form': form,
        'next': quote(next_url),
        'login_action': reverse('user-login-legacy'),
        'show_password_form': True,
    }
    return render(request, template, context)


# Not @enforce_csrf_checks: like `users.views.logout`, the check must not depend on USE_ENFORCE_CSRF_CHECKS
legacy_login._dont_enforce_csrf_checks = False


def _is_superuser(user: Any) -> bool:
    return isinstance(user, User) and user.is_active and user.is_superuser


def _open_legacy_session(request: HttpRequest, cleaned_data: Dict[str, Any], next_url: str) -> HttpResponse:
    """Mirror ``user_login``: open the session, honor "keep me logged in", pick the active organization."""
    user = cleaned_data['user']
    login(request, user, backend=LOGIN_BACKEND)
    logger.warning('Legacy password login used by superuser id=%s while OIDC is enabled', user.pk)
    if cleaned_data['persist_session'] is not True:
        # Set the session to expire when the browser is closed
        request.session['keep_me_logged_in'] = False
        request.session.set_expiry(0)
    try:
        organization = Organization.find_by_user(user)
    except ValueError:
        # A superuser without any membership can still reach /admin/ to repair the instance
        logger.warning('Legacy login: superuser id=%s has no organization; no active organization set', user.pk)
        return redirect(next_url)
    user.active_organization_id = organization.pk
    user.save(update_fields=['active_organization'])
    return redirect(next_url)
