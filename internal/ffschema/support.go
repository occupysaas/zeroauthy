package ffschema

// Support is zeroauthy's status for a catalog member (D-0200).
type Support string

const (
	// Supported members are accepted and executed or rendered.
	Supported Support = "supported"
	// Stored members are accepted, stored and exported, but fail at run
	// time (vendor flow actions, LR38b-2) or render as unavailable
	// (third-party widgets, LR38b-3).
	Stored Support = "stored"
)

// CoreActions are the flow actions Phase 1 executes (spec §1, LR38b-4).
// Every other catalog action is Stored.
var CoreActions = map[string][]string{
	"FLOW":  {"BOOLEAN_CONDITION", "DELAY_FLOW", "DO_NOTHING", "ERROR_MESSAGE", "MAP_VALUE", "RETURN_JSON", "STORE_VARS"},
	"JSON":  {"CREATE_JSON", "PARSE_JSON", "SERIALIZE_JSON"},
	"XML":   {"PARSE_XML", "SERIALIZE_XML"},
	"JWT":   {"DECODE_JWT", "SIGN_JWT", "VERIFY_JWT"},
	"OTP":   {"GENERATE_CODE", "VERIFY_CODE"},
	"EMAIL": {"VERIFY_EMAIL"},
	"HTTP":  {"SEND_REQUEST"},
	"AUTH0": {"CREATE_USER", "GET_USER", "UPDATE_USER", "SEND_REQUEST", "SEND_EMAIL", "SEND_SMS"},
}

// CoreVaultApps are the vault connection apps Phase 1 uses (LR38b-1).
var CoreVaultApps = []string{"HTTP", "JWT", "AUTH0"}

// UnavailableComponents render as unavailable (LR38b-3): they need
// third-party scripts in hosted pages (PAYMENT, GMAPS_ADDRESS), tenant code
// in the browser (CUSTOM), file storage (FILE), social sign-in inside a form
// (SOCIAL) or the verifiable credentials runtime.
var UnavailableComponents = map[string]bool{"PAYMENT": true, "GMAPS_ADDRESS": true, "AUTH0_VERIFIABLE_CREDENTIALS": true, "CUSTOM": true, "FILE": true, "SOCIAL": true}

// ActionSupport reports how zeroauthy handles a flow action.
func ActionSupport(typ, action string) Support {
	for _, a := range CoreActions[typ] {
		if a == action {
			return Supported
		}
	}
	return Stored
}

// VaultAppSupport reports how zeroauthy handles a vault connection app.
func VaultAppSupport(app string) Support {
	for _, a := range CoreVaultApps {
		if a == app {
			return Supported
		}
	}
	return Stored
}

// ComponentSupport reports how zeroauthy handles a form component type.
func ComponentSupport(typ string) Support {
	if UnavailableComponents[typ] {
		return Stored
	}
	return Supported
}
