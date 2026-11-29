package i18n

// KeyPasswordPolicyAlias is Auth0's signup key for a password that fails the
// policy. It is not in en.json and has no built-in text: when a tenant sets
// it for the language, it replaces all three password policy messages
// (too short, too long, character classes). The catalog test exempts it.
const KeyPasswordPolicyAlias = "signup.signup.password-policy-not-conformant"

// Keys used from Go code. The catalog test checks each exists in en.json.
const (
	KeyPhoneBackoff                  = "zeroauthy.common.phone-backoff"
	KeyPasskeyEnrollmentFailure      = "passkeys.passkey-enrollment.passkey-enrollment-failure"
	KeyPasskeyAuthenticationFailed   = "login-id.login-id.passkey-authentication-failed"
	KeyPasskeyNotAllowed             = "login-id.login-id.passkey-not-allowed"
	KeyNoPasskey                     = "login-id.login-id.no-passkey"
	KeyInvalidPasskey                = "login-id.login-id.invalid-passkey"
	KeyConflictPasswordPasskey       = "login-id.login-id.conflict-password-passkey"
	KeyPasswordNotAllowed            = "login-id.login-id.password-not-allowed"
	KeyInvalidIdentifier             = "login-id.login-id.invalid-identifier"
	KeyHostedFormChanged             = "zeroauthy.common.hosted-form-changed"
	KeyHostedFieldsInvalid           = "zeroauthy.common.hosted-fields-invalid"
	KeyWrongCredentials              = "login.login.wrong-credentials"
	KeyUserBlocked                   = "login.login.user-blocked"
	KeyPasswordChangeRequired        = "login.login.password-change-required"
	KeyEmailInUse                    = "signup.signup.email-in-use"
	KeyInvalidUsername               = "signup.signup.invalid-username"
	KeyTooManyAttempts               = "zeroauthy.common.too-many-attempts"
	KeyPasswordTooLong               = "zeroauthy.signup.password-too-long"
	KeyPasswordTooShort              = "zeroauthy.signup.password-too-short"
	KeyPasswordClasses               = "zeroauthy.signup.password-character-classes"
	KeyPasswordTypes                 = "zeroauthy.signup.password-character-types"
	KeyPasswordIdentical             = "zeroauthy.signup.password-identical-characters"
	KeyPasswordSequential            = "zeroauthy.signup.password-sequential-characters"
	KeyPasswordInHistory             = "zeroauthy.signup.password-in-history"
	KeyPasswordDictionary            = "zeroauthy.signup.password-in-dictionary"
	KeyPasswordPersonalInfo          = "zeroauthy.signup.password-personal-info"
	KeyUsernameTooShort              = "zeroauthy.signup.username-too-short"
	KeyUsernameTooLong               = "zeroauthy.signup.username-too-long"
	KeyErrSessionExpired             = "zeroauthy.error.session-expired"
	KeyErrNoConnection               = "zeroauthy.error.no-connection"
	KeyErrConnectionUnavailable      = "zeroauthy.error.connection-unavailable"
	KeyErrSignupDisabled             = "zeroauthy.error.signup-disabled"
	KeyErrServer                     = "zeroauthy.error.server-error"
	KeyErrReference                  = "zeroauthy.error.reference"
	KeyErrInvalidRequest             = "zeroauthy.error.invalid-request"
	KeyErrAccessDenied               = "zeroauthy.error.access-denied"
	KeyErrLogoutUnknownClient        = "zeroauthy.error.logout-unknown-client"
	KeyErrLogoutURL                  = "zeroauthy.error.logout-url-not-allowed"
	KeyErrSocialFailed               = "zeroauthy.error.social-failed"
	KeyErrSocialDenied               = "zeroauthy.error.social-denied"
	KeyErrSocialEmailRequired        = "zeroauthy.error.social-email-required"
	KeySocialButton                  = "zeroauthy.login.social-button"
	KeySocialSeparator               = "zeroauthy.login.social-separator"
	KeyEmailResetSubject             = "zeroauthy.email-reset-password.subject"
	KeyEmailVerifySubject            = "zeroauthy.email-verify-email.subject"
	KeyEmailInvitationSubject        = "zeroauthy.email-invitation.subject"
	KeyCIBAExpired                   = "zeroauthy.ciba.expiredText"
	KeyCIBAWrongUser                 = "zeroauthy.ciba.wrongUserText"
	KeyEmailWelcomeSubject           = "zeroauthy.email-welcome.subject"
	KeyEmailWelcomeHeading           = "zeroauthy.email-welcome.heading"
	KeyEmailWelcomeBody              = "zeroauthy.email-welcome.body"
	KeyEmailBlockedAccountSubject    = "zeroauthy.email-blocked-account.subject"
	KeyEmailBlockedAccountBody       = "zeroauthy.email-blocked-account.body"
	KeyEmailStolenCredentialsSubject = "zeroauthy.email-stolen-credentials.subject"
	KeyEmailStolenCredentialsBody    = "zeroauthy.email-stolen-credentials.body"
	// The user import completion email goes to operators, in English.
	KeyEmailImportDoneSubject   = "zeroauthy.email-import-done.subject"
	KeyEmailImportFailedSubject = "zeroauthy.email-import-done.subject-failed"
	KeyErrLogoutInvalid         = "zeroauthy.error.logout-invalid"
	KeyResetPasswordMismatch    = "reset-password.reset-password.password-mismatch"
	KeyResetNotChanged          = "zeroauthy.reset.not-changed"
)

// Password reset error screen keys (Auth0's reset-password-error screen).
const (
	KeyResetErrExpiredTitle = "reset-password.reset-password-error.eventTitleExpired"
	KeyResetErrExpired      = "reset-password.reset-password-error.descriptionExpired"
	KeyResetErrUsedTitle    = "reset-password.reset-password-error.eventTitleUsed"
	KeyResetErrUsed         = "reset-password.reset-password-error.descriptionUsed"
	KeyResetErrGenericTitle = "reset-password.reset-password-error.eventTitleGeneric"
	KeyResetErrGeneric      = "reset-password.reset-password-error.descriptionGeneric"
)

// Email verification result screen keys (Auth0's email-verification
// prompt).
const (
	KeyVerifiedTitle              = "email-verification.email-verification-result.verifiedTitle"
	KeyVerifiedDescription        = "email-verification.email-verification-result.verifiedDescription"
	KeyVerifyErrorTitle           = "email-verification.email-verification-result.errorTitle"
	KeyVerifyErrorDescription     = "email-verification.email-verification-result.errorDescription"
	KeyAlreadyVerifiedDescription = "email-verification.email-verification-result.alreadyVerifiedDescription"
)

// Device code entry errors (Auth0's device-code-activation screen). One
// message covers an unknown, expired or used code (D7); invalid-code is in
// the catalog because Auth0 documents it, and is not shown.
const (
	KeyDeviceNoCode             = "device-flow.device-code-activation.no-code"
	KeyDeviceInvalidCode        = "device-flow.device-code-activation.invalid-code"
	KeyDeviceInvalidExpiredCode = "device-flow.device-code-activation.invalid-expired-code"
)

const (
	KeyPasswordLeaked    = "zeroauthy.common.password-leaked"
	KeyBreachUnavailable = "zeroauthy.common.breach-unavailable"
)

const (
	KeyCaptchaInvalid     = "zeroauthy.captcha.invalid"
	KeyCaptchaUnavailable = "zeroauthy.captcha.unavailable"
)

// Hosted passwordless (Plan 34).
const (
	KeyPasswordlessInvalidEmail      = "zeroauthy.login-passwordless.invalid-email"
	KeyPasswordlessInvalidPhone      = "zeroauthy.login-passwordless.invalid-phone"
	KeyPasswordlessCountryNotAllowed = "zeroauthy.login-passwordless.country-not-allowed"
	KeyPasswordlessTooManySends      = "zeroauthy.login-passwordless.too-many-sends"
	KeyPasswordlessSendFailed        = "zeroauthy.login-passwordless.send-failed"
)

const (
	KeyOrganizationInvalid       = "organizations.organization-selection.invalid-organization"
	KeyOrganizationChoiceInvalid = "organizations.organization-picker.invalid-organization"
)

const (
	KeyPhoneUnableSend        = "zeroauthy.phone.unableSend"
	KeyPhoneEnterCodes        = "zeroauthy.phone.enterCodes"
	KeyPhoneInvalidCode       = "zeroauthy.phone.invalidCode"
	KeyPhoneInvalidNumber     = "zeroauthy.phone.invalidNumber"
	KeyPhoneMethodUnavailable = "zeroauthy.phone.methodUnavailable"
	KeyPhoneUnableEnroll      = "zeroauthy.phone.unableEnroll"
	KeyPhoneFactor            = "zeroauthy.phone.factorLabel"
)

// Forms for Actions (Plan 38b): the page title and the field and form
// error messages; FormErrorKey maps an error code (forms.Err*) to its key.
const (
	KeyFormTitle           = "zeroauthy.forms.title"
	KeyFormRequired        = "zeroauthy.forms.required"
	KeyFormTooLong         = "zeroauthy.forms.too_long"
	KeyFormTooShort        = "zeroauthy.forms.too_short"
	KeyFormTooSmall        = "zeroauthy.forms.too_small"
	KeyFormTooLarge        = "zeroauthy.forms.too_large"
	KeyFormInvalidEmail    = "zeroauthy.forms.invalid_email"
	KeyFormInvalidNumber   = "zeroauthy.forms.invalid_number"
	KeyFormInvalidUrl      = "zeroauthy.forms.invalid_url"
	KeyFormInvalidDate     = "zeroauthy.forms.invalid_date"
	KeyFormInvalidOption   = "zeroauthy.forms.invalid_option"
	KeyFormInvalidPhone    = "zeroauthy.forms.invalid_phone"
	KeyFormCaptcha         = "zeroauthy.forms.captcha"
	KeyFormUnavailable     = "zeroauthy.forms.unavailable"
	KeyFormTooManyAttempts = "zeroauthy.forms.too_many_attempts"
)
