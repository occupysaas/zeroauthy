// Package acul implements advanced hosted login presentation.
package acul

// Route identifies an existing standard page, not a new authentication path.
// Stored-only screens have Served false and no path or handler.
type Route struct {
	Prompt  string
	Path    string
	Handler string
	Served  bool
}

// Sources for the prompt/screen identifiers (names only, no UI content):
// text: https://auth0.com/docs/customize/login-pages/universal-login/customize-text-elements
// oas: https://auth0.com/docs/oas/management/v2/management-api-oas.json, PromptGroupNameEnum/ScreenGroupNameEnum.
// SDK inventory: auth0/universal-login, auth0-acul-js-v1.11.0,
// packages/auth0-acul-js/src/interfaces/screens (fixture contains names only).
// Served routes checked against internal/server/server.go, internal/login and
// internal/ui renderers. The spec's candidate list does not create absent pages.
var Screens = map[string]Route{
	"accept-invitation":                              {Prompt: "invitation"},                                                                                                 // text + oas; no distinct standard page
	"brute-force-protection-unblock":                 {Prompt: "brute-force-protection"},                                                                                     // text + oas; no distinct standard page
	"brute-force-protection-unblock-failure":         {Prompt: "brute-force-protection"},                                                                                     // text + oas; no distinct standard page
	"brute-force-protection-unblock-success":         {Prompt: "brute-force-protection"},                                                                                     // text + oas; no distinct standard page
	"confirmation":                                   {Prompt: "confirmation"},                                                                                               // oas (prompt family); no distinct standard page
	"consent":                                        {Prompt: "consent", Path: "/u/consent", Handler: "consent", Served: true},                                              // text + oas
	"customized-consent":                             {Prompt: "customized-consent"},                                                                                         // oas (prompt family); no distinct standard page
	"device-code-activation":                         {Prompt: "device-flow", Path: "/activate", Handler: "device_code", Served: true},                                       // text + oas
	"device-code-activation-allowed":                 {Prompt: "device-flow", Path: "/activate", Handler: "device_result", Served: true},                                     // text + oas
	"device-code-activation-denied":                  {Prompt: "device-flow", Path: "/activate", Handler: "device_result", Served: true},                                     // text + oas
	"device-code-confirmation":                       {Prompt: "device-flow", Path: "/activate", Handler: "device_confirm", Served: true},                                    // text + oas
	"email-identifier-challenge":                     {Prompt: "email-identifier-challenge"},                                                                                 // text + oas; no distinct standard page
	"email-otp-challenge":                            {Prompt: "email-otp-challenge"},                                                                                        // text + oas; no distinct standard page
	"email-verification-result":                      {Prompt: "email-verification", Path: "/u/email-verification", Handler: "email_verification", Served: true},             // text + oas
	"interstitial-captcha":                           {Prompt: "captcha"},                                                                                                    // text + oas; no distinct standard page
	"login":                                          {Prompt: "login", Path: "/u/login", Handler: "login", Served: true},                                                    // text + oas
	"login-email-verification":                       {Prompt: "login-email-verification"},                                                                                   // text + oas; no distinct standard page
	"login-id":                                       {Prompt: "login-id", Path: "/u/login", Handler: "login_id", Served: true},                                              // text + oas
	"login-password":                                 {Prompt: "login-password", Path: "/u/login/password", Handler: "login_password", Served: true},                         // text + oas
	"login-passwordless-email-code":                  {Prompt: "login-passwordless", Path: "/u/login-passwordless-email-code", Handler: "passwordless_code", Served: true},   // text + oas
	"login-passwordless-sms-otp":                     {Prompt: "login-passwordless", Path: "/u/login-passwordless-sms-otp", Handler: "passwordless_code", Served: true},      // text + oas
	"logout":                                         {Prompt: "logout", Path: "/oidc/logout", Handler: "logout_confirm", Served: true},                                      // text + oas
	"logout-aborted":                                 {Prompt: "logout"},                                                                                                     // oas (prompt family); no distinct standard page
	"logout-complete":                                {Prompt: "logout", Path: "/oidc/logout", Handler: "logged_out", Served: true},                                          // oas (prompt family)
	"mfa-begin-enroll-options":                       {Prompt: "mfa", Path: "/u/mfa", Handler: "mfa_enroll_options", Served: true},                                           // text + oas
	"mfa-country-codes":                              {Prompt: "mfa-sms"},                                                                                                    // text + oas; no distinct standard page
	"mfa-detect-browser-capabilities":                {Prompt: "mfa", Path: "/u/mfa-detect-browser-capabilities", Handler: "mfa_detect", Served: true},                       // text + oas
	"mfa-email-challenge":                            {Prompt: "mfa-email", Path: "/u/mfa-email-challenge", Handler: "mfa_email_challenge", Served: true},                    // text + oas
	"mfa-email-list":                                 {Prompt: "mfa-email"},                                                                                                  // text + oas; no distinct standard page
	"mfa-enroll-result":                              {Prompt: "mfa"},                                                                                                        // text + oas; no distinct standard page
	"mfa-login-options":                              {Prompt: "mfa", Path: "/u/mfa", Handler: "mfa_options", Served: true},                                                  // text + oas
	"mfa-otp-challenge":                              {Prompt: "mfa-otp", Path: "/u/mfa-otp-challenge", Handler: "mfa_otp_challenge", Served: true},                          // text + oas
	"mfa-otp-enrollment-code":                        {Prompt: "mfa-otp", Path: "/u/mfa-otp-enrollment", Handler: "mfa_otp_enroll_code", Served: true},                       // text + oas
	"mfa-otp-enrollment-qr":                          {Prompt: "mfa-otp", Path: "/u/mfa-otp-enrollment", Handler: "mfa_otp_enroll", Served: true},                            // text + oas
	"mfa-phone-challenge":                            {Prompt: "mfa-phone"},                                                                                                  // text + oas; no distinct standard page
	"mfa-phone-enrollment":                           {Prompt: "mfa-phone", Path: "/u/mfa-phone-enrollment", Handler: "mfa_phone_enroll", Served: true},                      // text + oas
	"mfa-push-challenge-push":                        {Prompt: "mfa-push"},                                                                                                   // text + oas; no distinct standard page
	"mfa-push-enrollment-qr":                         {Prompt: "mfa-push"},                                                                                                   // text + oas; no distinct standard page
	"mfa-push-list":                                  {Prompt: "mfa-push"},                                                                                                   // text + oas; no distinct standard page
	"mfa-push-welcome":                               {Prompt: "mfa-push"},                                                                                                   // text + oas; no distinct standard page
	"mfa-recovery-code-challenge":                    {Prompt: "mfa-recovery-code", Path: "/u/mfa-recovery-code-challenge", Handler: "mfa_recovery_challenge", Served: true}, // text + oas
	"mfa-recovery-code-challenge-new-code":           {Prompt: "mfa-recovery-code"},                                                                                          // oas (prompt family); no distinct standard page
	"mfa-recovery-code-enrollment":                   {Prompt: "mfa-recovery-code", Path: "/u/mfa-recovery-code-enrollment", Handler: "mfa_recovery_enroll", Served: true},   // text + oas
	"mfa-sms-challenge":                              {Prompt: "mfa-sms", Path: "/u/mfa-sms-challenge", Handler: "mfa_sms_challenge", Served: true},                          // text + oas
	"mfa-sms-enrollment":                             {Prompt: "mfa-sms"},                                                                                                    // text + oas; no distinct standard page
	"mfa-sms-list":                                   {Prompt: "mfa-sms"},                                                                                                    // text + oas; no distinct standard page
	"mfa-voice-challenge":                            {Prompt: "mfa-voice", Path: "/u/mfa-voice-challenge", Handler: "mfa_voice_challenge", Served: true},                    // text + oas
	"mfa-voice-enrollment":                           {Prompt: "mfa-voice"},                                                                                                  // text + oas; no distinct standard page
	"mfa-webauthn-change-key-nickname":               {Prompt: "mfa-webauthn", Path: "/u/mfa-webauthn-change-key-nickname", Handler: "mfa_webauthn", Served: true},           // text + oas
	"mfa-webauthn-enrollment-success":                {Prompt: "mfa-webauthn", Path: "/u/mfa-webauthn-enrollment-success", Handler: "mfa_webauthn", Served: true},            // text + oas
	"mfa-webauthn-error":                             {Prompt: "mfa-webauthn", Path: "/u/mfa-webauthn-roaming-challenge", Handler: "mfa_webauthn", Served: true},             // text + oas
	"mfa-webauthn-not-available-error":               {Prompt: "mfa-webauthn", Path: "/u/mfa-webauthn-roaming-challenge", Handler: "mfa_webauthn", Served: true},             // text + oas
	"mfa-webauthn-platform-challenge":                {Prompt: "mfa-webauthn", Path: "/u/mfa-webauthn-platform-challenge", Handler: "mfa_webauthn", Served: true},            // text + oas
	"mfa-webauthn-platform-enrollment":               {Prompt: "mfa-webauthn", Path: "/u/mfa-webauthn-platform-enrollment", Handler: "mfa_webauthn", Served: true},           // text + oas
	"mfa-webauthn-roaming-challenge":                 {Prompt: "mfa-webauthn", Path: "/u/mfa-webauthn-roaming-challenge", Handler: "mfa_webauthn", Served: true},             // text + oas
	"mfa-webauthn-roaming-enrollment":                {Prompt: "mfa-webauthn", Path: "/u/mfa-webauthn-roaming-enrollment", Handler: "mfa_webauthn", Served: true},            // text + oas
	"organization-picker":                            {Prompt: "organizations", Path: "/u/login", Handler: "organization-picker", Served: true},                              // text + oas
	"organization-selection":                         {Prompt: "organizations", Path: "/u/login", Handler: "organization-selection", Served: true},                           // text + oas
	"passkey-enrollment":                             {Prompt: "passkeys", Path: "/u/passkey-enrollment", Handler: "passkey-enrollment", Served: true},                       // oas (prompt family)
	"passkey-enrollment-local":                       {Prompt: "passkeys", Path: "/u/passkey-enrollment-local", Handler: "passkey-enrollment-local", Served: true},           // oas (prompt family)
	"pending-consent":                                {Prompt: "consent"},                                                                                                    // oas (prompt family); no distinct standard page
	"phone-identifier-challenge":                     {Prompt: "phone-identifier-challenge"},                                                                                 // text + oas; no distinct standard page
	"phone-identifier-enrollment":                    {Prompt: "phone-identifier-enrollment"},                                                                                // text + oas; no distinct standard page
	"redeem-ticket":                                  {Prompt: "common"},                                                                                                     // text + oas; no distinct standard page
	"reset-password":                                 {Prompt: "reset-password", Path: "/u/reset-password", Handler: "reset_password", Served: true},                         // text + oas
	"reset-password-email":                           {Prompt: "reset-password", Path: "/u/reset-password/request", Handler: "reset_email_sent", Served: true},               // text + oas
	"reset-password-error":                           {Prompt: "reset-password", Path: "/u/reset-password", Handler: "reset_error", Served: true},                            // text + oas
	"reset-password-mfa-email-challenge":             {Prompt: "reset-password"},                                                                                             // text + oas; no distinct standard page
	"reset-password-mfa-otp-challenge":               {Prompt: "reset-password"},                                                                                             // text + oas; no distinct standard page
	"reset-password-mfa-phone-challenge":             {Prompt: "reset-password"},                                                                                             // text + oas; no distinct standard page
	"reset-password-mfa-push-challenge-push":         {Prompt: "reset-password"},                                                                                             // text + oas; no distinct standard page
	"reset-password-mfa-recovery-code-challenge":     {Prompt: "reset-password"},                                                                                             // text + oas; no distinct standard page
	"reset-password-mfa-sms-challenge":               {Prompt: "reset-password"},                                                                                             // text + oas; no distinct standard page
	"reset-password-mfa-voice-challenge":             {Prompt: "reset-password"},                                                                                             // text + oas; no distinct standard page
	"reset-password-mfa-webauthn-platform-challenge": {Prompt: "reset-password", Path: "/u/mfa-webauthn-platform-challenge", Handler: "mfa_webauthn", Served: true},          // text + oas
	"reset-password-mfa-webauthn-roaming-challenge":  {Prompt: "reset-password", Path: "/u/mfa-webauthn-roaming-challenge", Handler: "mfa_webauthn", Served: true},           // text + oas
	"reset-password-request":                         {Prompt: "reset-password", Path: "/u/reset-password/request", Handler: "reset_request", Served: true},                  // text + oas
	"reset-password-success":                         {Prompt: "reset-password", Path: "/u/reset-password", Handler: "reset_success", Served: true},                          // text + oas
	"signup":                                         {Prompt: "signup", Path: "/u/signup", Handler: "signup", Served: true},                                                 // text + oas
	"signup-id":                                      {Prompt: "signup-id", Path: "/u/signup/identifier", Handler: "signup-id", Served: true},                                // text + oas
	"signup-password":                                {Prompt: "signup-password", Path: "/u/signup/password", Handler: "signup-password", Served: true},                      // text + oas
}
