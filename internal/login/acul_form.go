package login

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// formAuthentic reports whether a posted form belongs to the transaction's
// own page. Standard pages carry the transaction's CSRF field. A page served
// by an advanced (ACUL) rendering has no such field: the SDK posts its own
// form (Plan 44, LR44-6). Such a post is accepted only when all hold:
//   - the transaction's current screen was served by ACUL (ACULScreen);
//   - the post carries the SDK's acul-sdk marker;
//   - its Origin header is the transaction's own origin (a missing Origin
//     is refused, whatever the Referer says);
//
// and, checked by loadTxn before this, the state names this tenant's
// unexpired transaction bound to the browser's SameSite=Lax transaction
// cookie, which a cross-site form post does not carry.
func formAuthentic(r *http.Request, f *flow) bool {
	if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(f.txn.CSRFToken)) == 1 {
		return true
	}
	return aculPost(r, f)
}

// aculPost reports whether r is the ACUL SDK's post for the transaction's
// current ACUL screen from the transaction's own origin (see formAuthentic).
func aculPost(r *http.Request, f *flow) bool {
	if f.txn.HostedState.ACULScreen == "" || r.PostForm.Get("acul-sdk") == "" {
		return false
	}
	origin := r.Header.Get("Origin")
	return origin != "" && f.txn.Origin != "" && strings.EqualFold(strings.TrimSuffix(origin, "/"), strings.TrimSuffix(f.txn.Origin, "/"))
}
