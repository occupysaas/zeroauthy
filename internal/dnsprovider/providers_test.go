package dnsprovider

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCloudflare(t *testing.T) {
	for _, mode := range []string{"success", "auth", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			records := map[string]string{"keep": "unrelated"}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer throwaway-token" {
					t.Error("missing bearer")
				}
				if mode == "auth" {
					http.Error(w, "no", 403)
					return
				}
				if mode == "timeout" {
					<-r.Context().Done()
					return
				}
				switch r.Method {
				case "GET":
					if r.URL.Query().Get("name.exact") != "_acme-challenge.example.test" || r.URL.Query().Get("content.exact") != "value" {
						t.Error("missing structured exact filters")
					}
					out := []map[string]string{}
					for id, v := range records {
						out = append(out, map[string]string{"id": id, "type": "TXT", "name": "_acme-challenge.example.test", "content": v})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": out, "result_info": map[string]int{"total_pages": 1}})
				case "POST":
					var in map[string]any
					_ = json.NewDecoder(r.Body).Decode(&in)
					records["owned"] = in["content"].(string)
					fmt.Fprint(w, `{"success":true,"result":{"id":"owned"}}`)
				case "DELETE":
					delete(records, strings.TrimPrefix(r.URL.Path, "/zones/zone-id/dns_records/"))
					fmt.Fprint(w, `{"success":true,"result":{}}`)
				default:
					t.Errorf("method %s", r.Method)
				}
			}))
			defer srv.Close()
			p := NewCloudflare("example.test", "zone-id", "throwaway-token", WithHTTP(srv.URL, srv.Client(), 50*time.Millisecond))
			err := p.Present(context.Background(), "_acme-challenge.example.test", "value")
			if mode != "success" {
				rec := Record{ID: "owned", Zone: "example.test", Name: "_acme-challenge.example.test", Value: "value", Created: true}
				if cleanupErr := p.CleanUpOwned(context.Background(), rec); cleanupErr == nil {
					t.Fatal("cleanup accepted failure")
				}
				if err == nil || strings.Contains(err.Error(), "throwaway-token") {
					t.Fatalf("failure=%v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = p.CleanUp(context.Background(), "_acme-challenge.example.test", "value"); err != nil {
				t.Fatal(err)
			}
			if len(records) != 1 || records["keep"] != "unrelated" {
				t.Fatalf("cleanup: %v", records)
			}
		})
	}
}

func TestRoute53(t *testing.T) {
	for _, mode := range []string{"success", "auth", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			values := []string{`"unrelated"`}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/route53/aws4_request") || r.Header.Get("X-Amz-Date") == "" {
					t.Error("missing SigV4")
				}
				if mode == "auth" {
					http.Error(w, "no", 403)
					return
				}
				if mode == "timeout" {
					<-r.Context().Done()
					return
				}
				if r.Method == "GET" {
					fmt.Fprint(w, `<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.example.test.</Name><Type>TXT</Type><TTL>90</TTL><ResourceRecords>`)
					for _, v := range values {
						fmt.Fprint(w, "<ResourceRecord><Value>")
						_ = xml.EscapeText(w, []byte(v))
						fmt.Fprint(w, "</Value></ResourceRecord>")
					}
					fmt.Fprint(w, `</ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>`)
					return
				}
				b, _ := io.ReadAll(r.Body)
				var in struct {
					ChangeBatch struct {
						Changes []struct {
							Action string
							Set    struct {
								TTL    int
								Values []string `xml:"ResourceRecords>ResourceRecord>Value"`
							} `xml:"ResourceRecordSet"`
						} `xml:"Changes>Change"`
					}
				}
				if err := xml.Unmarshal(b, &in); err != nil {
					t.Error(err)
				}
				if len(in.ChangeBatch.Changes) != 2 {
					t.Errorf("invalid change: %s", b)
					return
				}
				change := in.ChangeBatch.Changes[1]
				if in.ChangeBatch.Changes[0].Action != "DELETE" || change.Action != "CREATE" || change.Set.TTL != 90 {
					t.Errorf("action/TTL: %s", b)
				}
				values = change.Set.Values
				fmt.Fprint(w, `<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/test</Id></ChangeInfo></ChangeResourceRecordSetsResponse>`)
			}))
			defer srv.Close()
			p := NewRoute53("example.test", "zone-id", "test-id", "throwaway-secret", WithHTTP(srv.URL, srv.Client(), 50*time.Millisecond))
			err := p.Present(context.Background(), "_acme-challenge.example.test", "value")
			if mode != "success" {
				rec := Record{ID: "_acme-challenge.example.test.", Zone: "example.test", Name: "_acme-challenge.example.test", Value: "value", Created: true}
				if cleanupErr := p.CleanUpOwned(context.Background(), rec); cleanupErr == nil {
					t.Fatal("cleanup accepted failure")
				}
				if err == nil || strings.Contains(err.Error(), "throwaway-secret") {
					t.Fatalf("failure=%v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = p.CleanUp(context.Background(), "_acme-challenge.example.test", "value"); err != nil {
				t.Fatal(err)
			}
			if len(values) != 1 || values[0] != `"unrelated"` {
				t.Fatalf("cleanup: %v", values)
			}
		})
	}
}

// Transactional delete/create is required on Route 53: a plain UPSERT can
// overwrite an unrelated value written between our list and change calls.
func TestRoute53ConcurrentValue(t *testing.T) {
	var request []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			fmt.Fprint(w, `<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.example.test.</Name><Type>TXT</Type><TTL>30</TTL><ResourceRecords><ResourceRecord><Value>"keep"</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>`)
			return
		}
		request, _ = io.ReadAll(r.Body)
		// Reject the stale delete atomically as the real provider does; never
		// overwrite a record set whose values have changed since the GET.
		http.Error(w, "InvalidChangeBatch", 400)
	}))
	defer srv.Close()
	p := NewRoute53("example.test", "zone-id", "id", "secret", WithHTTP(srv.URL, srv.Client(), time.Second))
	if err := p.Present(context.Background(), "_acme-challenge.example.test", "value"); err == nil {
		t.Fatal("concurrent change accepted")
	}
	if !strings.Contains(string(request), "<Action>DELETE</Action>") || !strings.Contains(string(request), "<Action>CREATE</Action>") || strings.Contains(string(request), "UPSERT") {
		t.Fatalf("change is not conditional on old values: %s", request)
	}
}
