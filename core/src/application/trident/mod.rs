use std::{future::Future, time::Duration};

use ferriskey_domain::common::request_origin;
use tokio::time::{Instant, sleep_until, timeout};
use tracing::warn;

use crate::{
    ApplicationService,
    domain::{
        authentication::value_objects::Identity,
        common::entities::app_errors::CoreError,
        trident::ports::{
            BurnRecoveryCodeInput, BurnRecoveryCodeOutput, ChallengeOtpInput, ChallengeOtpOutput,
            CompletePasswordResetInput, CompletePasswordResetOutput, GenerateRecoveryCodeInput,
            GenerateRecoveryCodeOutput, LoginProgress, MagicLinkInput, PasskeyAuthenticateInput,
            PasskeyAuthenticateOutput, PasskeyRequestOptionsInput, RequestPasswordResetInput,
            SetupOtpInput, SetupOtpOutput, TridentService, UpdatePasswordInput,
            VerifyMagicLinkInput, VerifyMagicLinkOutput, VerifyOtpInput, VerifyOtpOutput,
            VerifyResetTokenInput, WebAuthnPublicKeyAuthenticateInput,
            WebAuthnPublicKeyAuthenticateOutput, WebAuthnPublicKeyCreateOptionsInput,
            WebAuthnPublicKeyCreateOptionsOutput, WebAuthnPublicKeyRequestOptionsInput,
            WebAuthnPublicKeyRequestOptionsOutput, WebAuthnValidatePublicKeyInput,
            WebAuthnValidatePublicKeyOutput,
        },
    },
};

const MAGIC_LINK_RESPONSE_DELAY: Duration = Duration::from_millis(500);
const MAGIC_LINK_WORK_TIMEOUT: Duration = Duration::from_secs(10);

async fn accept_magic_link_request(
    delivery: impl Future<Output = Result<(), CoreError>> + Send + 'static,
) {
    let deadline = Instant::now() + MAGIC_LINK_RESPONSE_DELAY;
    let origin = request_origin::current().unwrap_or_default();
    tokio::spawn(request_origin::scope(origin, async move {
        match timeout(MAGIC_LINK_WORK_TIMEOUT, delivery).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => warn!(%error, "Failed to process an email sign-in request"),
            Err(_) => warn!("Processing an email sign-in request timed out"),
        }
    }));

    // Account lookup, token work and SMTP delivery never decide when the
    // accepted request returns. Ineligible addresses get no email.
    sleep_until(deadline).await;
}

impl TridentService for ApplicationService {
    async fn continue_login(
        &self,
        identity: Identity,
        realm_name: String,
        session_code: String,
        webapp_base_url: String,
        second_factor_verified: bool,
        skip_action: Option<crate::domain::user::entities::RequiredAction>,
    ) -> Result<LoginProgress, CoreError> {
        self.trident_service
            .continue_login(
                identity,
                realm_name,
                session_code,
                webapp_base_url,
                second_factor_verified,
                skip_action,
            )
            .await
    }
    async fn burn_recovery_code(
        &self,
        identity: Identity,
        input: BurnRecoveryCodeInput,
    ) -> Result<BurnRecoveryCodeOutput, CoreError> {
        self.trident_service
            .burn_recovery_code(identity, input)
            .await
    }

    async fn challenge_otp(
        &self,
        identity: Identity,
        input: ChallengeOtpInput,
    ) -> Result<ChallengeOtpOutput, CoreError> {
        self.trident_service.challenge_otp(identity, input).await
    }

    async fn generate_recovery_code(
        &self,
        identity: Identity,
        input: GenerateRecoveryCodeInput,
    ) -> Result<GenerateRecoveryCodeOutput, CoreError> {
        self.trident_service
            .generate_recovery_code(identity, input)
            .await
    }

    async fn setup_otp(
        &self,
        identity: Identity,
        input: SetupOtpInput,
    ) -> Result<SetupOtpOutput, CoreError> {
        self.trident_service.setup_otp(identity, input).await
    }

    async fn update_password(
        &self,
        identity: Identity,
        input: UpdatePasswordInput,
    ) -> Result<LoginProgress, CoreError> {
        self.trident_service.update_password(identity, input).await
    }

    async fn verify_otp(
        &self,
        identity: Identity,
        input: VerifyOtpInput,
    ) -> Result<VerifyOtpOutput, CoreError> {
        self.trident_service.verify_otp(identity, input).await
    }

    async fn webauthn_public_key_authenticate(
        &self,
        identity: Identity,
        input: WebAuthnPublicKeyAuthenticateInput,
    ) -> Result<WebAuthnPublicKeyAuthenticateOutput, CoreError> {
        self.trident_service
            .webauthn_public_key_authenticate(identity, input)
            .await
    }

    async fn webauthn_public_key_create(
        &self,
        identity: Identity,
        input: WebAuthnValidatePublicKeyInput,
    ) -> Result<WebAuthnValidatePublicKeyOutput, CoreError> {
        self.trident_service
            .webauthn_public_key_create(identity, input)
            .await
    }

    async fn webauthn_public_key_create_options(
        &self,
        identity: Identity,
        input: WebAuthnPublicKeyCreateOptionsInput,
    ) -> Result<WebAuthnPublicKeyCreateOptionsOutput, CoreError> {
        self.trident_service
            .webauthn_public_key_create_options(identity, input)
            .await
    }

    async fn webauthn_public_key_request_options(
        &self,
        identity: Identity,
        input: WebAuthnPublicKeyRequestOptionsInput,
    ) -> Result<WebAuthnPublicKeyRequestOptionsOutput, CoreError> {
        self.trident_service
            .webauthn_public_key_request_options(identity, input)
            .await
    }

    async fn passkey_request_options(
        &self,
        input: PasskeyRequestOptionsInput,
    ) -> Result<WebAuthnPublicKeyRequestOptionsOutput, CoreError> {
        self.trident_service.passkey_request_options(input).await
    }

    async fn passkey_authenticate(
        &self,
        input: PasskeyAuthenticateInput,
    ) -> Result<PasskeyAuthenticateOutput, CoreError> {
        let realm_name = input.realm_name.clone();
        let result = self.trident_service.passkey_authenticate(input).await;
        if let Err(error) = &result {
            self.trident_service
                .record_sign_in_failure(&realm_name, "passkey", error)
                .await;
        }
        result
    }

    async fn decline_provider_link(
        &self,
        realm_name: String,
        session_code: uuid::Uuid,
    ) -> Result<(), CoreError> {
        self.trident_service
            .decline_provider_link(realm_name, session_code)
            .await
    }

    async fn generate_magic_link(&self, input: MagicLinkInput) -> Result<(), CoreError> {
        if input.provider_link.is_some() {
            return self.trident_service.generate_magic_link(input).await;
        }
        let Some(prepared) = self.trident_service.prepare_magic_link(&input).await? else {
            return Ok(());
        };

        let trident = self.trident_service.clone();
        accept_magic_link_request(async move { trident.deliver_magic_link(input, prepared).await })
            .await;
        Ok(())
    }

    async fn verify_magic_link(
        &self,
        input: VerifyMagicLinkInput,
    ) -> Result<VerifyMagicLinkOutput, CoreError> {
        let realm_name = input.realm_name.clone();
        let result = self.trident_service.verify_magic_link(input).await;
        if let Err(error) = &result {
            self.trident_service
                .record_sign_in_failure(&realm_name, "email_link", error)
                .await;
        }
        result
    }

    async fn request_password_reset(
        &self,
        input: RequestPasswordResetInput,
    ) -> Result<(), CoreError> {
        self.trident_service.request_password_reset(input).await
    }

    async fn complete_password_reset(
        &self,
        input: CompletePasswordResetInput,
    ) -> Result<CompletePasswordResetOutput, CoreError> {
        self.trident_service.complete_password_reset(input).await
    }

    async fn verify_reset_token(&self, input: VerifyResetTokenInput) -> Result<(), CoreError> {
        self.trident_service.verify_reset_token(input).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn email_link_acknowledgement_waits_for_its_deadline_and_delivery_can_continue() {
        let started = Instant::now();
        accept_magic_link_request(async { Ok(()) }).await;
        assert!(started.elapsed() >= MAGIC_LINK_RESPONSE_DELAY);

        let (release, wait) = oneshot::channel();
        let (finished, completion) = oneshot::channel();
        accept_magic_link_request(async move {
            wait.await.expect("the caller is still waiting");
            finished.send(()).expect("delivery completion is observed");
            Ok(())
        })
        .await;

        release.send(()).expect("delivery survives the response");
        completion
            .await
            .expect("delivery finishes after the response");
    }
}
