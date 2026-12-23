package events

import (
	"bytes"
	"testing"
	"time"
)

func TestProfile(t *testing.T) {
	e := Event{SpecVersion: SpecVersion, ID: "e9", Source: "urn:yuyaiq:catalog", Type: "catalog.product.updated.v1", Tenant: "42", ContentType: "application/json", Time: time.Now(), Data: []byte(`{"name":"demo"}`), Correlation: "c", Causation: "p", AggregateVersion: 2}
	b, err := Encode(e)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(b)
	if err != nil || got.ID != e.ID || got.Tenant != e.Tenant || got.Causation != "p" || got.Correlation != "c" || got.AggregateVersion != 2 {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range [][]byte{
		append(append([]byte(nil), b...), []byte("{}")...),
		bytes.Replace(b, []byte(`"tenant":"42"`), []byte(`"tenant":"42","tenant":"43"`), 1),
		bytes.Replace(b, []byte(`"tenant":"42"`), []byte(`"TENANT":"42"`), 1),
		bytes.Replace(b, []byte(`"tenant":"42"`), []byte(`"tenant":"042"`), 1),
		bytes.Replace(b, []byte(`"tenant":"42"`), []byte(`"tenant":null`), 1),
		make([]byte, MaxWireBytes+1),
	} {
		if _, err := Decode(bad); err != ErrInvalid {
			t.Fatalf("invalid input accepted: %v", err)
		}
	}
}
