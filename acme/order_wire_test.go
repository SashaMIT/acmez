package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

func TestNewOrderSendsRequestFieldsOnWire(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notBefore := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := notBefore.Add(24 * time.Hour)
	identifiers := []Identifier{{Type: "dns", Value: "site.example"}}
	for _, tc := range []struct {
		name  string
		order Order
		want  string
	}{
		{
			name: "first order",
			want: `{"identifiers":[{"type":"dns","value":"site.example"}]}`,
		},
		{
			name: "optional request fields",
			order: Order{NotBefore: &notBefore, NotAfter: &notAfter,
				Profile: "example", Replaces: "ZXhhbXBsZQ.AQ"},
			want: `{"identifiers":[{"type":"dns","value":"site.example"}],"notBefore":"2026-01-01T00:00:00Z","notAfter":"2026-01-02T00:00:00Z","profile":"example","replaces":"ZXhhbXBsZQ.AQ"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want map[string]any
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			mux.HandleFunc("GET /directory", func(w http.ResponseWriter, r *http.Request) {
				base := "http://" + r.Host
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q,"meta":{"profiles":{"example":"Test profile"}}}`,
					base+"/new-nonce", base+"/new-account", base+"/new-order")
			})
			mux.HandleFunc("HEAD /new-nonce", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(replayNonce, "dGVzdC1ub25jZQ")
				w.WriteHeader(http.StatusNoContent)
			})
			mux.HandleFunc("POST /new-order", func(w http.ResponseWriter, r *http.Request) {
				var envelope struct{ Payload string }
				if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				body, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				var got map[string]any
				if err := json.Unmarshal(body, &got); err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("newOrder payload = %s, want %s", body, tc.want)
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprint(w, `{"type":"urn:ietf:params:acme:error:malformed","detail":"unexpected order payload"}`)
					return
				}
				base := "http://" + r.Host
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set(replayNonce, "dGVzdC1uZXh0LW5vbmNl")
				w.Header().Set("Location", base+"/order/1")
				w.WriteHeader(http.StatusCreated)
				fmt.Fprintf(w, `{"status":"pending","identifiers":[{"type":"dns","value":"site.example"}],"expires":"2026-01-03T00:00:00Z","authorizations":[%q],"finalize":%q}`,
					base+"/authz/1", base+"/order/1/finalize")
			})
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)
			client := &Client{Directory: server.URL + "/directory", HTTPClient: server.Client()}
			account := Account{Location: server.URL + "/account/1", PrivateKey: key}
			tc.order.Identifiers = identifiers
			order, err := client.NewOrder(t.Context(), account, tc.order)
			if err != nil {
				t.Fatal(err)
			}
			if order.Status != "pending" || order.Location != server.URL+"/order/1" ||
				order.Expires.IsZero() || !reflect.DeepEqual(order.Authorizations, []string{server.URL + "/authz/1"}) ||
				order.Finalize != server.URL+"/order/1/finalize" {
				t.Fatalf("unexpected order response: %+v", order)
			}
		})
	}
}
