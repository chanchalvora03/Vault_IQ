import os

from webauthn import (
    generate_registration_options,
    verify_registration_response,
    generate_authentication_options,
    verify_authentication_response,
    base64url_to_bytes,
)
from webauthn.helpers.structs import (
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

# Windows Hello / WebAuthn works on localhost without an HTTPS certificate.
# Keep these values aligned with the URL used in the browser.
RP_ID = os.environ.get("VAULTIQ_RP_ID", "localhost")
ORIGIN = os.environ.get("VAULTIQ_ORIGIN", "http://localhost:5000")


def registration_options(username, user_id, exclude_id=None):
    excludes = []
    if exclude_id:
        excludes = [PublicKeyCredentialDescriptor(id=base64url_to_bytes(exclude_id))]

    return generate_registration_options(
        rp_id=RP_ID,
        rp_name="VaultIQ",
        user_id=str(user_id).encode("utf-8"),
        user_name=username,
        user_display_name=username,
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=excludes,
    )


def verify_registration(credential, challenge):
    return verify_registration_response(
        credential=credential,
        expected_challenge=base64url_to_bytes(challenge),
        expected_origin=ORIGIN,
        expected_rp_id=RP_ID,
        require_user_verification=True,
    )


def authentication_options(credential_id):
    return generate_authentication_options(
        rp_id=RP_ID,
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(credential_id))
        ],
        user_verification=UserVerificationRequirement.REQUIRED,
    )


def verify_authentication(credential, challenge, public_key, sign_count):
    return verify_authentication_response(
        credential=credential,
        expected_challenge=base64url_to_bytes(challenge),
        expected_rp_id=RP_ID,
        expected_origin=ORIGIN,
        credential_public_key=base64url_to_bytes(public_key),
        credential_current_sign_count=sign_count,
        require_user_verification=True,
    )
