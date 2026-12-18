package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFakesRecordAndFail(t *testing.T) {
	s := &server{}
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	post := func(path, body string) int {
		r, err := http.Post(ts.URL+path, "application/x-www-form-urlencoded", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if c := post("/2010-04-01/Accounts/AC1/Messages.json", "To=%2B14155550100&Body=x"); c != 201 {
		t.Fatal(c)
	}
	if c := post("/2010-04-01/Accounts/AC1/Calls.json", "To=%2B14155559999"); c != 400 {
		t.Fatal(c)
	}
	if c := post("/", "Action=Publish&PhoneNumber=%2B14155550100"); c != 200 {
		t.Fatal(c)
	}
	if len(s.recs) != 3 || s.recs[0].Kind != "twilio_message" || s.recs[1].Kind != "twilio_call" || s.recs[2].Kind != "sns_publish" {
		t.Fatalf("recs=%+v", s.recs)
	}
}

func TestLox24FakeRecordsAndRejectsInvalidPhone(t *testing.T) {
	s := &server{}
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	post := func(body string) (int, string) {
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/sms", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-LOX24-AUTH-TOKEN", "lox-token")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var b strings.Builder
		if _, err := io.Copy(&b, r.Body); err != nil {
			t.Fatal(err)
		}
		return r.StatusCode, b.String()
	}
	status, body := post(`{"phone":"+14155550100","service_code":"direct","text":"Code 123456","sender_id":"Auth"}`)
	if status != 201 || !strings.Contains(body, `"uuid":"loxfake-`) {
		t.Fatalf("text: %d %s", status, body)
	}
	status, body = post(`{"phone":"+14155550100","service_code":"text2speech_ssml","text":"<speak>Code 123456</speak>","voice_lang":"EN"}`)
	if status != 201 || !strings.Contains(body, `"uuid":"loxfake-`) {
		t.Fatalf("voice: %d %s", status, body)
	}
	status, body = post(`{"phone":"+14155559999","service_code":"direct","text":"Code 123456"}`)
	if status != 400 || !strings.Contains(body, `"propertyPath":"phone"`) {
		t.Fatalf("invalid phone: %d %s", status, body)
	}
	if len(s.recs) != 3 || s.recs[0].Kind != "lox24_sms" || s.recs[1].Kind != "lox24_voice" ||
		s.recs[0].Headers["X-LOX24-AUTH-TOKEN"] != "lox-token" || !strings.Contains(s.recs[0].Body, `"sender_id":"Auth"`) {
		t.Fatalf("recs=%+v", s.recs)
	}
}
