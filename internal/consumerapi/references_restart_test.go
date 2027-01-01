package consumerapi

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// Catches a cursor from an earlier run silently skipping references in a new log.
func TestReferenceDiscoveryRejectsCursorFromPreviousInstance(t *testing.T) {
	original := referenceFixture(t)
	cursor := readEdges(t, original.h, claimsPath+original.claim+inboundPath+"&limit=1").NextCursor
	if cursor == "" {
		t.Fatal("first page has no continuation token")
	}
	restarted := referenceFixture(t)
	base := claimsPath + restarted.claim + inboundPath
	rec, _ := do(t, restarted.h, "GET", base+"&cursor="+url.QueryEscape(cursor), nil)
	if rec.Code != 400 {
		t.Fatalf("stale cursor returned %d, want 400: %s", rec.Code, rec.Body.String())
	}
	for _, start := range []string{"", "&cursor=", "&cursor=0"} {
		var got []string
		for _, ref := range readEdges(t, restarted.h, base+start).References {
			got = append(got, ref.ReferenceID)
		}
		if fmt.Sprint(got) != fmt.Sprint(restarted.incoming) {
			t.Fatalf("fresh traversal %q = %v, want %v", start, got, restarted.incoming)
		}
	}
}

// Instance binding must not bypass numeric or log-bound validation.
func TestReferenceDiscoveryRejectsMalformedInstanceCursor(t *testing.T) {
	f := referenceFixture(t)
	base := claimsPath + f.claim + inboundPath
	instance, position, ok := strings.Cut(readEdges(t, f.h, base+"&limit=1").NextCursor, ":")
	if !ok || len(instance) != 64 {
		t.Fatalf("cursor is not bound to a log ID: %q", instance)
	}
	prefix := instance + ":"
	for _, cursor := range []string{
		position, "1", "00", prefix, prefix + "-1", prefix + "+1", prefix + " 1",
		prefix + "1.0", prefix + "1:0", prefix + "999999999999999999999999",
		prefix + "9999", "wrong-instance:0", strings.Repeat("00", 32) + ":" + position,
	} {
		rec, _ := do(t, f.h, "GET", base+"&cursor="+url.QueryEscape(cursor), nil)
		if rec.Code != 400 {
			t.Errorf("cursor %q returned %d, want 400", cursor, rec.Code)
		}
	}
}

// Dropping a malformed pair would return the first page as if it were the next.
func TestReferenceDiscoveryRejectsMalformedQuery(t *testing.T) {
	f := referenceFixture(t)
	base := claimsPath + f.claim + inboundPath
	for _, query := range []string{"&cursor=5%zz", "&limit=%", "&kind=cites;limit=1", "&other=%zz"} {
		rec, _ := do(t, f.h, "GET", base+query, nil)
		if rec.Code != 400 {
			t.Errorf("query %q returned %d, want 400", query, rec.Code)
		}
	}
}
