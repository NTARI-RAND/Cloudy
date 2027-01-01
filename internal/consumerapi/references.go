package consumerapi

import (
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/NTARI-RAND/Cloudy/internal/techtree"
)

// referenceExport contains structural fields only. Decimal-string nanoseconds
// preserve every signed timestamp bit in clients whose JSON numbers are doubles.
type referenceExport struct {
	ReferenceID  string `json:"reference_id"`
	Platform     string `json:"platform"`
	Asserter     string `json:"asserter"`
	Kind         string `json:"kind"`
	From         string `json:"from"`
	To           string `json:"to"`
	Nonce        string `json:"nonce"`
	AssertedAtNs string `json:"asserted_at_ns"`
	Signature    string `json:"signature"`
}

type referenceQuery struct {
	inbound       bool
	kind          techtree.RefKind
	cursor, limit int
}

func (s *Server) parseReferenceQuery(raw string) (referenceQuery, error) {
	result := referenceQuery{limit: 50}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return result, errors.New("malformed query string")
	}
	for _, name := range []string{"direction", "kind", "cursor", "limit"} {
		if len(q[name]) > 1 {
			return result, errors.New("reference query parameters must not be repeated")
		}
	}
	switch q.Get("direction") {
	case "inbound":
		result.inbound = true
	case "outbound":
	default:
		return result, errors.New("direction must be inbound or outbound")
	}
	result.kind = techtree.RefKind(q.Get("kind"))
	if _, present := q["kind"]; present && result.kind == "" {
		return result, errors.New("kind must name an existing reference kind")
	}
	// Cursors share the marketplace's "<log ID>:<position>" form, so a position
	// from an earlier in-memory log is refused instead of skipping references.
	if cursor := q.Get("cursor"); cursor != "" {
		result.cursor, err = marketCursorPosition(cursor, hx(s.logID[:]))
		if err != nil {
			return result, errors.New("cursor is malformed or from an earlier run; restart without a cursor")
		}
	}
	if q.Has("limit") {
		result.limit, err = marketPageNumber(q.Get("limit"))
		if err != nil {
			return result, errors.New("limit must be an integer from 1 through 100")
		}
	}
	return result, nil
}

func (s *Server) handleGetReferences(w http.ResponseWriter, r *http.Request) {
	raw, ok := decodeHex32(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "claim id must be 32-byte hex")
		return
	}
	query, err := s.parseReferenceQuery(r.URL.RawQuery)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	refs, next, err := s.tree.References(techtree.ClaimID(raw), query.inbound, query.kind, query.cursor, query.limit)
	s.mu.Unlock()
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, techtree.ErrUnknownClaim) {
			status = http.StatusNotFound
		}
		writeErr(w, status, err.Error())
		return
	}
	out := make([]referenceExport, 0, len(refs))
	for _, ref := range refs {
		out = append(out, exportReference(ref))
	}
	cursor := ""
	if next >= 0 {
		cursor = hx(s.logID[:]) + ":" + strconv.Itoa(next)
	}
	writeJSON(w, http.StatusOK, struct {
		References []referenceExport `json:"references"`
		NextCursor string            `json:"next_cursor"`
	}{out, cursor})
}

func exportReference(ref techtree.Reference) referenceExport {
	id := ref.ID()
	return referenceExport{
		ReferenceID: hex.EncodeToString(id[:]), Platform: ref.Platform, Asserter: hx(ref.Asserter), Kind: string(ref.Kind),
		From: hex.EncodeToString(ref.From[:]), To: hex.EncodeToString(ref.To[:]), Nonce: hex.EncodeToString(ref.Nonce[:]),
		AssertedAtNs: strconv.FormatInt(ref.AssertedAt.UnixNano(), 10), Signature: hx(ref.Signature),
	}
}
