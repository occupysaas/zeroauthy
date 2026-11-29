package server

import "net/http"

func (a mgmtAPI) GetRiskAssessmentsSettings(w http.ResponseWriter, r *http.Request) {
	scoped(w, r, a.h.GetRiskAssessmentsSettings, "read:attack_protection")
}
func (a mgmtAPI) PatchRiskAssessmentsSettings(w http.ResponseWriter, r *http.Request) {
	scoped(w, r, a.h.PatchRiskAssessmentsSettings, "update:attack_protection")
}
func (a mgmtAPI) GetRiskAssessmentsNewDevice(w http.ResponseWriter, r *http.Request) {
	scoped(w, r, a.h.GetRiskAssessmentsNewDevice, "read:attack_protection")
}
func (a mgmtAPI) PatchRiskAssessmentsNewDevice(w http.ResponseWriter, r *http.Request) {
	scoped(w, r, a.h.PatchRiskAssessmentsNewDevice, "update:attack_protection")
}
func (a mgmtAPI) PostUserRiskAssessmentsClear(w http.ResponseWriter, r *http.Request, id string) {
	scoped(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.PostUserRiskAssessmentsClear(w, r, id) }, "update:users")
}
