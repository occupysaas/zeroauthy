// Fake Stripe is a loopback-only acceptance fixture. It never records credentials.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

type request struct {
	Key         string `json:"key"`
	Email       string `json:"email"`
	Name        string `json:"name"`
	UserID      string `json:"user_id"`
	ContentType string `json:"content_type"`
}
type fake struct {
	next      int
	race      chan struct{}
	raceCalls int
	mu        sync.Mutex
	requests  []request
	customers map[string]string
	fail      bool
	delay     bool
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == "POST" && r.URL.Path == "/control/race":
		f.race = make(chan struct{})
		f.raceCalls = 0
		fmt.Fprint(w, `{}`)
	case r.Method == "POST" && r.URL.Path == "/control/fail":
		f.fail = true
		fmt.Fprint(w, `{}`)
	case r.Method == "POST" && r.URL.Path == "/control/delay":
		f.delay = true
		fmt.Fprint(w, `{}`)
	case r.Method == "GET" && r.URL.Path == "/control":
		_ = json.NewEncoder(w).Encode(map[string]any{"requests": f.requests, "customers": f.customers})
	case r.Method == "POST" && r.URL.Path == "/v1/customers":
		r.Body = http.MaxBytesReader(w, r.Body, 16384)
		if err := r.ParseForm(); err != nil {
			http.Error(w, `{}`, 400)
			return
		}
		key := r.Header.Get("Idempotency-Key")
		f.requests = append(f.requests, request{key, r.PostForm.Get("email"), r.PostForm.Get("name"), r.PostForm.Get("metadata[zeroauthy_user_id]"), r.Header.Get("Content-Type")})
		if f.fail {
			f.fail = false
			http.Error(w, `{"error":"fixture body must never be logged"}`, 500)
			return
		}
		if f.delay {
			f.delay = false
			time.Sleep(3500 * time.Millisecond)
			return
		}
		if f.race != nil {
			gate := f.race
			f.raceCalls++
			if f.raceCalls == 2 {
				close(gate)
				f.race = nil
			}
			f.mu.Unlock()
			select {
			case <-gate:
			case <-r.Context().Done():
			}
			f.mu.Lock()
		}

		id := f.customers[key]
		if id == "" {
			f.next++
			id = fmt.Sprintf("cus_fixture%d", f.next)
			f.customers[key] = id
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
	case r.Method == "DELETE" && len(r.URL.Path) > len("/v1/customers/") && r.URL.Path[:len("/v1/customers/")] == "/v1/customers/":
		id := r.URL.Path[len("/v1/customers/"):]
		for key, value := range f.customers {
			if value == id {
				delete(f.customers, key)
				_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "deleted": true})
				return
			}
		}
		http.NotFound(w, r)
	default:
		http.NotFound(w, r)
	}
}
func main() {
	s := &http.Server{Addr: "127.0.0.1:9186", Handler: &fake{customers: map[string]string{}}, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(s.ListenAndServe())
}
