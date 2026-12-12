package console

import (
	"crypto/sha256"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitkox/esf/internal/factory"
)

const ordersRoute = "/api/v1/console/orders"

func denyOrderRead(w http.ResponseWriter) {
	writeError(w, http.StatusForbidden, "order_access_denied", "A current project role and gateway identity are required for this work order.")
}

func (s *Server) handleOrderIndex(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	offset := parseOffset(query.Get("cursor"))
	limit := parseInt(query.Get("limit"), defaultPageLimit, maxPageLimit)
	rows, total := []factory.OrderView{}, 0
	if mode := s.cfg.Factory.Orders.Mode; mode != "" && mode != "disabled" {
		desk, err := factory.OpenOrderDesk(s.cfg.Factory, false)
		if err == nil {
			rows, total, err = desk.Index(offset, limit)
		}
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "order_index_unavailable", "The work order index is unavailable.")
			return
		}
	}
	// Preserve the original array shape for clients requesting the first page.
	if !query.Has("limit") && !query.Has("cursor") {
		writeJSON(w, http.StatusOK, rows)
		return
	}
	page := PageMeta{Limit: limit, Offset: min(offset, total), Total: total}
	if end := page.Offset + len(rows); end < total {
		page.NextCursor = strconv.Itoa(end)
	}
	writeJSON(w, http.StatusOK, struct {
		Orders []factory.OrderView `json:"orders"`
		Page   PageMeta            `json:"page"`
	}{rows, page})
}

func (s *Server) handleOrders(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Work order access is read-only.")
		return
	}
	// The local evaluation switch never opens work orders.
	if !s.authRequired() || !orderTransport(r) {
		denyOrderRead(w)
		return
	}
	id := r.PathValue("id")
	if id == "" {
		s.handleOrderIndex(w, r)
		return
	}
	// Reopen on every request so a role revocation or gateway key rotation
	// also takes effect on previously issued attachment URLs.
	desk, err := factory.OpenOrderDesk(s.cfg.Factory, false)
	if err != nil {
		denyOrderRead(w)
		return
	}
	reader, ok := verifyOrderIdentity(r, desk.ReadKey(), s.now())
	if !ok || !desk.Reader(reader.User, reader.Role, reader.Project) {
		denyOrderRead(w)
		return
	}
	name := r.PathValue("name")
	if name == "" {
		view, err := desk.ViewFor(id, reader.User, reader.Role)
		if err != nil || view.ID != id || view.Subject != reader.Subject {
			denyOrderRead(w)
			return
		}
		s.recordOrderAccess(r, reader)
		writeJSON(w, http.StatusOK, view)
		return
	}
	subjects := r.Header.Values("X-ESF-Order-Subject")
	if len(subjects) != 1 || subjects[0] != reader.Subject ||
		name == "." || name == ".." || strings.ContainsAny(name, "/\\:") ||
		!utf8.ValidString(name) || strings.IndexFunc(name, unicode.IsControl) != -1 {
		denyOrderRead(w)
		return
	}
	// Attachment checks this subject against the same snapshot used to
	// resolve the file. A prior detail request conveys no authority.
	data, err := desk.Attachment(id, name, reader.Subject)
	if err != nil {
		denyOrderRead(w)
		return
	}
	s.recordOrderAccess(r, reader)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	_, _ = w.Write(data)
}

func (s *Server) recordOrderAccess(r *http.Request, reader orderIdentity) {
	// A gateway can correlate its signed assertion with this grant without
	// leaving a replayable credential or private filename in either log.
	digest := sha256.Sum256([]byte(r.Header.Get(orderIdentityHeader)))
	s.orderLog.Info("console: order access granted", "route", r.Pattern,
		"order", r.PathValue("id"), "subject", reader.Subject, "project", reader.Project,
		"user", reader.User, "role", reader.Role, "assertion_sha256", fmt.Sprintf("%x", digest))
}
