package server

import (
	"net/http"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
)

// Tenant network ACLs (Plan 38c, D-0250).

func (a mgmtAPI) GetNetworkAcls(w http.ResponseWriter, r *http.Request, p mgmtapi.GetNetworkAclsParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetNetworkAcls(w, r, p) }, "read:network_acls")
}

func (a mgmtAPI) PostNetworkAcls(w http.ResponseWriter, r *http.Request) {
	scopedAll(w, r, a.h.PostNetworkAcls, "create:network_acls")
}

func (a mgmtAPI) GetNetworkAcl(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetNetworkAcl(w, r, id) }, "read:network_acls")
}

func (a mgmtAPI) PutNetworkAcl(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.PutNetworkAcl(w, r, id) }, "update:network_acls")
}

func (a mgmtAPI) PatchNetworkAcl(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.PatchNetworkAcl(w, r, id) }, "update:network_acls")
}

func (a mgmtAPI) DeleteNetworkAcl(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.DeleteNetworkAcl(w, r, id) }, "delete:network_acls")
}
