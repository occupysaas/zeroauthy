package server

import (
	"net/http"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
)

func (a mgmtAPI) GetDeviceCredentials(w http.ResponseWriter, r *http.Request, p mgmtapi.GetDeviceCredentialsParams) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetDeviceCredentials(w, r, p) }, "read:device_credentials", "create:current_user_device_credentials", "delete:current_user_device_credentials")
}
func (a mgmtAPI) PostDeviceCredentials(w http.ResponseWriter, r *http.Request) {
	scoped(w, r, a.h.PostDeviceCredentials, "create:current_user_device_credentials")
}
func (a mgmtAPI) DeleteDeviceCredential(w http.ResponseWriter, r *http.Request, id string) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.DeleteDeviceCredential(w, r, id) }, "delete:device_credentials", "delete:current_user_device_credentials")
}
