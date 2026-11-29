package i18n

import "strings"

var formErrorKeys = []string{KeyFormRequired, KeyFormTooLong, KeyFormTooShort, KeyFormTooSmall, KeyFormTooLarge, KeyFormInvalidEmail, KeyFormInvalidNumber, KeyFormInvalidUrl, KeyFormInvalidDate, KeyFormInvalidOption, KeyFormInvalidPhone, KeyFormCaptcha, KeyFormUnavailable, KeyFormTooManyAttempts}

// FormErrorKey is the catalog key of a forms error code, if it has one.
func FormErrorKey(code string) (string, bool) {
	for _, k := range formErrorKeys {
		if strings.TrimPrefix(k, "zeroauthy.forms.") == code {
			return k, true
		}
	}
	return KeyFormTitle, false
}
