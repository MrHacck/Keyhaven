from django.urls import path

from accounts import access, dashboard, passkeys

urlpatterns = [
    path("", access.signin, name="signin"),
    path("join/", access.join, name="join"),
    path("verify/<str:kind>/", access.verify_mail, name="verify-mail"),
    path("join/authenticator/", access.enroll, name="enroll"),
    path("sign-in/code/", access.second, name="second"),
    path("recover/", access.recover, name="recover"),
    path("recover/password/", access.reset_password, name="reset-password"),
    path("sign-out/", access.signout, name="signout"),
    path("account/", dashboard.account, name="account"),
    path("account/confirm/", dashboard.confirm, name="confirm"),
    path("account/codes/replace/", dashboard.rotate_codes, name="new-codes"),
    path("account/sessions/end-others/", dashboard.end_others, name="end-others"),
    path("account/passkeys/<int:pk>/remove/", dashboard.remove_key, name="remove-key"),
    path("account/authenticator/start/", dashboard.begin_replace, name="begin-replace"),
    path("account/authenticator/replace/", dashboard.replace, name="replace"),
    path("passkeys/<str:mode>/options/", passkeys.options, name="key-options"),
    path("passkeys/<str:mode>/finish/", passkeys.finish, name="key-finish"),
]
