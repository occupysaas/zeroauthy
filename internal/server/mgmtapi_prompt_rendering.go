package server

import (
	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"net/http"
)

func (a mgmtAPI) GetRendering(w http.ResponseWriter, r *http.Request, p mgmtapi.PromptGroupNameEnum, s mgmtapi.ScreenGroupNameEnum) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetRendering(w, r, p, s) }, "read:prompts")
}
func (a mgmtAPI) PatchRendering(w http.ResponseWriter, r *http.Request, p mgmtapi.PromptGroupNameEnum, s mgmtapi.ScreenGroupNameEnum) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.PatchRendering(w, r, p, s) }, "update:prompts")
}
func (a mgmtAPI) GetAllRendering(w http.ResponseWriter, r *http.Request, p mgmtapi.GetAllRenderingParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetAllRendering(w, r, p) }, "read:prompts")
}
func (a mgmtAPI) PatchBulkRendering(w http.ResponseWriter, r *http.Request) {
	scopedAll(w, r, a.h.PatchBulkRendering, "update:prompts")
}
