package ui

import (
	"encoding/json"
	"github.com/zeroauthy/zeroauthy/internal/i18n"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"strings"
	"testing"
)

func TestScreenViewStandardData(t *testing.T) {
	tenant := TenantView(&store.Tenant{Name: "tenant", FriendlyName: "Friendly", EnabledLocales: []string{"en", "fr"}}, i18n.Default())
	v := NewScreenView("login_password", tenant, LoginStageData{LoginData: LoginData{State: "s", CSRF: "never", Login: "person@example.test", Error: i18n.Default().T(i18n.KeyWrongCredentials)}})
	if v.Prompt != "login-password" || v.Screen != "login-password" || v.Tenant["name"] != "tenant" || v.Data["username"] != "person@example.test" || v.Errors[0].Code != "wrong-credentials" {
		t.Fatalf("view %+v", v)
	}
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), "never") {
		t.Fatal("CSRF leaked")
	}
}
func TestScreenViewVariants(t *testing.T) {
	for _, tc := range []struct {
		page, screen string
		data         any
	}{
		{"mfa_webauthn", "reset-password-mfa-webauthn-platform-challenge", MFAData{WebAuthnPrompt: "reset-password", WebAuthnScreen: "reset-password-mfa-webauthn-platform-challenge"}},
		{"device_result", "device-code-activation-allowed", true}, {"device_result", "device-code-activation-denied", false},
		{"organization-picker", "organization-picker", OrganizationData{}},
		{"passwordless_code", "login-passwordless-sms-otp", PasswordlessData{SMS: true, Identifier: "+15555550100"}},
		{"passkey-enrollment-local", "passkey-enrollment-local", SignupData{}},
		{"mfa_otp_enroll_code", "mfa-otp-enrollment-code", MFAData{Secret: "throwaway"}},
	} {
		v := NewScreenView(tc.page, Tenant{}, tc.data)
		if v.Screen != tc.screen {
			t.Fatalf("%s: %+v", tc.page, v)
		}
	}
}

func TestScreenViewLinksAndAlternates(t *testing.T) {
	v := NewScreenView("login_password", Tenant{}, LoginStageData{LoginData: LoginData{State: "x&other=y", Social: []SocialButton{{Connection: "tenant-social", Label: "Social"}}}})
	if v.Links["edit_identifier"] != "/u/login?state=x%26other%3Dy" {
		t.Fatalf("unescaped state: %s", v.Links["edit_identifier"])
	}
	if _, ok := v.AlternateConnections[0]["strategy"]; ok {
		t.Fatal("invented strategy from connection name")
	}
}
