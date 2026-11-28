package server

import (
	"net/http"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
)

// Forms and Flows (Plan 38b): each route requires its OpenAPI scope.

func (a mgmtAPI) ListForms(w http.ResponseWriter, r *http.Request, p mgmtapi.ListFormsParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.ListForms(w, r, p) }, "read:forms")
}
func (a mgmtAPI) CreateForm(w http.ResponseWriter, r *http.Request) {
	scopedAll(w, r, a.h.CreateForm, "create:forms")
}
func (a mgmtAPI) GetForm(w http.ResponseWriter, r *http.Request, id string, p mgmtapi.GetFormParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetForm(w, r, id, p) }, "read:forms")
}
func (a mgmtAPI) UpdateForm(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.UpdateForm(w, r, id) }, "update:forms")
}
func (a mgmtAPI) DeleteForm(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.DeleteForm(w, r, id) }, "delete:forms")
}
func (a mgmtAPI) ListFlows(w http.ResponseWriter, r *http.Request, p mgmtapi.ListFlowsParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.ListFlows(w, r, p) }, "read:flows")
}
func (a mgmtAPI) CreateFlow(w http.ResponseWriter, r *http.Request) {
	scopedAll(w, r, a.h.CreateFlow, "create:flows")
}
func (a mgmtAPI) GetFlow(w http.ResponseWriter, r *http.Request, id string, p mgmtapi.GetFlowParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetFlow(w, r, id, p) }, "read:flows")
}
func (a mgmtAPI) UpdateFlow(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.UpdateFlow(w, r, id) }, "update:flows")
}
func (a mgmtAPI) DeleteFlow(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.DeleteFlow(w, r, id) }, "delete:flows")
}
func (a mgmtAPI) ListFlowExecutions(w http.ResponseWriter, r *http.Request, flowID string, p mgmtapi.ListFlowExecutionsParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.ListFlowExecutions(w, r, flowID, p) }, "read:flows_executions")
}
func (a mgmtAPI) GetFlowExecution(w http.ResponseWriter, r *http.Request, flowID, id string, p mgmtapi.GetFlowExecutionParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetFlowExecution(w, r, flowID, id, p) }, "read:flows_executions")
}
func (a mgmtAPI) DeleteFlowExecution(w http.ResponseWriter, r *http.Request, flowID, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.DeleteFlowExecution(w, r, flowID, id) }, "delete:flows_executions")
}
func (a mgmtAPI) ListFlowsVaultConnections(w http.ResponseWriter, r *http.Request, p mgmtapi.ListFlowsVaultConnectionsParams) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.ListFlowsVaultConnections(w, r, p) }, "read:flows_vault_connections")
}
func (a mgmtAPI) CreateFlowsVaultConnection(w http.ResponseWriter, r *http.Request) {
	scopedAll(w, r, a.h.CreateFlowsVaultConnection, "create:flows_vault_connections")
}
func (a mgmtAPI) GetFlowsVaultConnection(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.GetFlowsVaultConnection(w, r, id) }, "read:flows_vault_connections")
}
func (a mgmtAPI) UpdateFlowsVaultConnection(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.UpdateFlowsVaultConnection(w, r, id) }, "update:flows_vault_connections")
}
func (a mgmtAPI) DeleteFlowsVaultConnection(w http.ResponseWriter, r *http.Request, id string) {
	scopedAll(w, r, func(w http.ResponseWriter, r *http.Request) { a.h.DeleteFlowsVaultConnection(w, r, id) }, "delete:flows_vault_connections")
}
