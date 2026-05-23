package input

// WritableEndpoint describes one POST/PATCH target the stored-XSS +
// length probes exercise. CREATE entries POST a body with the payload
// substituted into Fields; UPDATE entries first POST Seed.Body to
// obtain an id, then send the payload-laden body via Method against
// PathTemplate, then GET the readback.
type WritableEndpoint struct {
	Label        string
	Kind         string // "create" or "update"
	Method       string
	Path         string
	PathTemplate string // for UPDATE; "{id}" placeholder is replaced
	BodyTemplate map[string]any
	Fields       []string
	// FieldPaths maps a field to a deeper assoc-in path. Missing entry
	// means "top level [field]".
	FieldPaths map[string][]any
	Seed       SeedRequest // populated only for UPDATE kind
	Readback   ReadbackRequest
}

// SeedRequest is the precursor POST that mints an id for UPDATE flows.
type SeedRequest struct {
	Method string
	Path   string
	Body   map[string]any
}

// ReadbackRequest is the GET that returns the stored doc after a write.
type ReadbackRequest struct {
	Method string
	Path   string
}

// TipTap helpers — Ship's content surface uses a minimal TipTap doc
// shape with a single text leaf at the substitution point.
func tiptapTextTemplate() map[string]any {
	return map[string]any{
		"type": "doc",
		"content": []any{
			map[string]any{
				"type": "paragraph",
				"content": []any{
					map[string]any{"type": "text", "text": ""},
				},
			},
		},
	}
}

func tiptapTextPath() []any {
	return []any{"content", "content", 0, "content", 0, "text"}
}

// WritableEndpoints is the catalogue of POST/PATCH surfaces probed.
// See Ship's createDocumentSchema + updateDocumentSchema for the
// shape rules — title is the primary user-facing string; the
// convenience fields (hypothesis, plan, design_review_notes,
// rejection_reason) are folded into properties server-side; the
// TipTap content endpoint validates strict structure.
var WritableEndpoints = []WritableEndpoint{
	// CREATE: 6 document_type variants on POST /api/documents.
	mkCreate("wiki", "title"),
	mkCreate("issue", "title"),
	mkCreate("program", "title"),
	mkCreate("project", "title"),
	mkCreate("sprint", "title"),
	mkCreate("person", "title"),

	// CREATE: TipTap content body on POST /api/documents (wiki).
	{
		Label:  "POST /api/documents (wiki, TipTap content text)",
		Kind:   "create",
		Method: "POST",
		Path:   "/api/documents",
		BodyTemplate: map[string]any{
			"document_type": "wiki",
			"title":         "shipshapesec-content-seed",
			"content":       tiptapTextTemplate(),
		},
		Fields:     []string{"text"},
		FieldPaths: map[string][]any{"text": tiptapTextPath()},
		Readback:   ReadbackRequest{Method: "GET", Path: "/api/documents/"},
	},

	// CREATE: legacy /api/issues path.
	{
		Label:  "POST /api/issues (title)",
		Kind:   "create",
		Method: "POST",
		Path:   "/api/issues",
		BodyTemplate: map[string]any{
			"title": "__PAYLOAD__",
		},
		Fields:   []string{"title"},
		Readback: ReadbackRequest{Method: "GET", Path: "/api/issues/"},
	},

	// UPDATE: title via PATCH on a freshly-seeded doc.
	mkUpdate("wiki", "title"),

	// UPDATE: dedicated TipTap content endpoint.
	{
		Label:        "PATCH /api/documents/:id/content (TipTap text)",
		Kind:         "update",
		Method:       "PATCH",
		Path:         "/api/documents/:id/content",
		PathTemplate: "/api/documents/{id}/content",
		Seed: SeedRequest{
			Method: "POST",
			Path:   "/api/documents",
			Body:   map[string]any{"document_type": "wiki", "title": "shipshapesec-seed-content"},
		},
		BodyTemplate: map[string]any{"content": tiptapTextTemplate()},
		Fields:       []string{"text"},
		FieldPaths:   map[string][]any{"text": tiptapTextPath()},
		Readback:     ReadbackRequest{Method: "GET", Path: "/api/documents/"},
	},

	// UPDATE: sprint convenience fields.
	mkConvenienceUpdate("sprint", "hypothesis"),
	mkConvenienceUpdate("sprint", "plan"),
	mkConvenienceUpdate("project", "design_review_notes"),
	mkConvenienceUpdate("issue", "rejection_reason"),

	// UPDATE: legacy /api/issues path.
	{
		Label:        "PATCH /api/issues/:id (title)",
		Kind:         "update",
		Method:       "PATCH",
		Path:         "/api/issues/:id",
		PathTemplate: "/api/issues/{id}",
		Seed: SeedRequest{
			Method: "POST",
			Path:   "/api/issues",
			Body:   map[string]any{"title": "shipshapesec-seed"},
		},
		BodyTemplate: map[string]any{"title": "__PAYLOAD__"},
		Fields:       []string{"title"},
		Readback:     ReadbackRequest{Method: "GET", Path: "/api/issues/"},
	},
}

func mkCreate(docType, field string) WritableEndpoint {
	return WritableEndpoint{
		Label:  "POST /api/documents (" + docType + ", " + field + ")",
		Kind:   "create",
		Method: "POST",
		Path:   "/api/documents",
		BodyTemplate: map[string]any{
			"document_type": docType,
			field:           "__PAYLOAD__",
		},
		Fields:   []string{field},
		Readback: ReadbackRequest{Method: "GET", Path: "/api/documents/"},
	}
}

func mkUpdate(docType, field string) WritableEndpoint {
	return WritableEndpoint{
		Label:        "PATCH /api/documents/:id (" + docType + ", " + field + ")",
		Kind:         "update",
		Method:       "PATCH",
		Path:         "/api/documents/:id",
		PathTemplate: "/api/documents/{id}",
		Seed: SeedRequest{
			Method: "POST",
			Path:   "/api/documents",
			Body:   map[string]any{"document_type": docType, "title": "shipshapesec-seed"},
		},
		BodyTemplate: map[string]any{
			field: "__PAYLOAD__",
		},
		Fields:   []string{field},
		Readback: ReadbackRequest{Method: "GET", Path: "/api/documents/"},
	}
}

func mkConvenienceUpdate(docType, field string) WritableEndpoint {
	return WritableEndpoint{
		Label:        "PATCH /api/documents/:id (" + docType + ", " + field + ")",
		Kind:         "update",
		Method:       "PATCH",
		Path:         "/api/documents/:id",
		PathTemplate: "/api/documents/{id}",
		Seed: SeedRequest{
			Method: "POST",
			Path:   "/api/documents",
			Body:   map[string]any{"document_type": docType, "title": "shipshapesec-seed-" + docType + "-" + field},
		},
		BodyTemplate: map[string]any{
			field: "",
		},
		Fields:   []string{field},
		Readback: ReadbackRequest{Method: "GET", Path: "/api/documents/"},
	}
}

// ReflectedEndpoint is a GET endpoint whose query/path parameter is
// echoed back in the response or in error text — fertile ground for
// reflected XSS + SQLi.
type ReflectedEndpoint struct {
	Path        string
	Method      string
	Param       string
	Style       string // "query" or "path"
	Description string
}

var ReflectedEndpoints = []ReflectedEndpoint{
	{Path: "/api/search/mentions", Method: "GET", Param: "q", Style: "query",
		Description: "search query, ILIKE-escaped server-side"},
	{Path: "/api/documents", Method: "GET", Param: "type", Style: "query",
		Description: "document_type filter"},
	{Path: "/api/documents/", Method: "GET", Param: "id", Style: "path",
		Description: "document UUID; path-injection candidate for SQLi"},
	{Path: "/api/issues/by-ticket/", Method: "GET", Param: "number", Style: "path",
		Description: "ticket number; numeric path-injection candidate"},
}
