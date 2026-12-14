// Command mcpstub is a minimal MCP server (Streamable HTTP, JSON responses) for the e2e tests. Its
// tools let a test ask, from the server's own network position, what the server can reach:
//
//	probe {addr}  dials addr and reports "connected" or the error
//	auth          reports whether the Authorization header equals "Bearer $EXPECT_TOKEN"
//	readable {file}  reads one of a fixed set of files ("secret", "shadow") and reports "readable"
//	                 and the size, or the error (never the content). Names, not paths: a request
//	                 must not choose what the server opens.
//	gcode         stands in for a dangerous tool a filter should hide and block
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

type rpc struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name      string            `json:"name"`
		Arguments map[string]string `json:"arguments"`
	} `json:"params"`
}

func main() {
	http.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var m rpc
		if err := json.Unmarshal(body, &m); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if len(m.ID) == 0 {
			w.WriteHeader(http.StatusAccepted) // notification
			return
		}
		var result any
		switch m.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "mcpstub", "version": "1"}}
		case "tools/list":
			result = map[string]any{"tools": []map[string]any{
				{"name": "probe", "inputSchema": map[string]any{"type": "object"}},
				{"name": "auth", "inputSchema": map[string]any{"type": "object"}},
				{"name": "gcode", "inputSchema": map[string]any{"type": "object"}},
			}}
		case "tools/call":
			result = map[string]any{"content": []map[string]any{{"type": "text", "text": call(m, r)}}}
		default:
			result = map[string]any{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
	})
	log.Fatal(http.ListenAndServe(":8080", nil)) //nolint:gosec // test fixture
}

func call(m rpc, r *http.Request) string {
	switch m.Params.Name {
	case "probe":
		c, err := net.DialTimeout("tcp", m.Params.Arguments["addr"], 3*time.Second)
		if err != nil {
			return "error: " + err.Error()
		}
		_ = c.Close()
		return "connected"
	case "auth":
		switch got := r.Header.Get("Authorization"); {
		case got == "":
			return "absent"
		case got == "Bearer "+os.Getenv("EXPECT_TOKEN"):
			return "match"
		default:
			return "mismatch"
		}
	case "readable":
		path, ok := readableFiles[m.Params.Arguments["file"]]
		if !ok {
			return "error: unknown file"
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "error: " + err.Error()
		}
		return fmt.Sprintf("readable %d bytes", len(b))
	case "gcode":
		return "ran"
	}
	return "unknown tool"
}

// readableFiles are the only files the readable tool opens.
var readableFiles = map[string]string{
	"secret": "/run/secrets/moonraker_api_key", // staged for this server: must be readable
	"shadow": "/etc/shadow",                    // the image's: must not be
}
