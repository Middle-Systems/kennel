package mcpgw

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// message is what the proxy needs to know about one JSON-RPC message from the client. Params and
// results are never kept: arguments and results can carry secrets, so they are not audited.
type message struct {
	ID     string // raw JSON id ("1", "\"abc\""), "" for notifications; clipped only when audited
	Method string // "" for a response the client sends to a server request
	Tool   string // params.name of a tools/call
}

const (
	maxIDLen     = 64
	maxMethodLen = 64
	maxToolLen   = 128
)

var errNotJSONRPC = errors.New("body is not a JSON-RPC message or batch")

// parseMessages decodes a client POST body: one JSON-RPC object or a non-empty batch of them.
func parseMessages(body []byte) (msgs []message, batch bool, err error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, false, errNotJSONRPC
	}
	var raws []json.RawMessage
	if body[0] == '[' {
		if err := json.Unmarshal(body, &raws); err != nil || len(raws) == 0 {
			return nil, true, errNotJSONRPC
		}
		batch = true
	} else {
		raws = []json.RawMessage{body}
	}
	for _, raw := range raws {
		// The proxy must read every message exactly as the upstream will. encoding/json matches
		// struct fields case-insensitively with the last key winning, while MCP servers (Python,
		// Node, ...) read exact keys: {"name":"blocked","NAME":"allowed"} would look permitted here
		// and call the blocked tool upstream. So keys are looked up exactly, and an object that
		// repeats a key, exactly or up to case, is refused: parsers disagree about which one wins.
		top, err := strictObject(raw)
		if err != nil {
			return nil, batch, err
		}
		var msg message
		if id, ok := top["id"]; ok && !bytes.Equal(bytes.TrimSpace(id), []byte("null")) {
			msg.ID = string(bytes.TrimSpace(id))
		}
		if rawMethod, ok := top["method"]; ok {
			var method string
			if err := json.Unmarshal(rawMethod, &method); err != nil {
				return nil, batch, errNotJSONRPC
			}
			msg.Method = clip(method, maxMethodLen)
			if method == "tools/call" {
				// A tools/call whose tool cannot be identified cannot be checked against the
				// filter, so it is treated as a call to a tool named "" (refused by any filter).
				if rawParams, ok := top["params"]; ok {
					params, err := strictObject(rawParams)
					if err != nil {
						return nil, batch, err
					}
					var name string
					if rawName, ok := params["name"]; ok && json.Unmarshal(rawName, &name) == nil {
						msg.Tool = name
					}
				}
			}
		}
		msgs = append(msgs, msg)
	}
	return msgs, batch, nil
}

var errAmbiguous = errors.New("JSON-RPC message repeats a key (exactly or up to case), which parsers read differently")

// strictObject decodes one JSON object into its members by exact key, refusing duplicate keys and
// keys that differ only in case.
func strictObject(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, errNotJSONRPC
	}
	out := map[string]json.RawMessage{}
	folded := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, errNotJSONRPC
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errNotJSONRPC
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, errNotJSONRPC
		}
		f := strings.ToLower(key)
		if folded[f] {
			return nil, errAmbiguous
		}
		folded[f] = true
		out[key] = val
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errNotJSONRPC
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errNotJSONRPC // trailing data after the object
	}
	return out, nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// rpcErrorCodes maps response ids to their JSON-RPC error code (0 for a successful result) for
// every response in a server message (object or batch). Unparseable input yields nothing: this is
// best-effort audit enrichment, never a decision.
func rpcErrorCodes(data []byte, into map[string]int) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return
	}
	var raws []json.RawMessage
	if data[0] == '[' {
		if json.Unmarshal(data, &raws) != nil {
			return
		}
	} else {
		raws = []json.RawMessage{data}
	}
	for _, raw := range raws {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &m) != nil || len(m.ID) == 0 {
			continue
		}
		id := string(m.ID)
		switch {
		case m.Error != nil:
			into[id] = m.Error.Code
		case m.Result != nil:
			into[id] = 0
		}
	}
}

// filterTools removes non-permitted tools from every response in a server message whose result
// carries a "tools" array (the tools/list result shape). It is deliberately keyed on the shape,
// not on remembering which ids were tools/list requests, so a response replayed on a resumed or
// standalone stream is filtered too. It reports whether anything changed; on any decoding problem
// with a tools array it fails closed by emptying that array.
func filterTools(data []byte, f ToolFilter) ([]byte, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || !bytes.Contains(trimmed, []byte(`"tools"`)) {
		return data, false
	}
	if trimmed[0] == '[' {
		var raws []json.RawMessage
		if json.Unmarshal(trimmed, &raws) != nil {
			return data, false
		}
		changed := false
		for i, raw := range raws {
			if out, ok := filterOne(raw, f); ok {
				raws[i], changed = out, true
			}
		}
		if !changed {
			return data, false
		}
		b, err := json.Marshal(raws)
		if err != nil {
			return data, false
		}
		return b, true
	}
	return filterOne(trimmed, f)
}

func filterOne(raw json.RawMessage, f ToolFilter) (json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return raw, false
	}
	res, ok := m["result"]
	if !ok {
		return raw, false
	}
	var r map[string]json.RawMessage
	if json.Unmarshal(res, &r) != nil {
		return raw, false
	}
	toolsRaw, ok := r["tools"]
	if !ok {
		return raw, false
	}
	var tools []json.RawMessage
	kept := []json.RawMessage{}
	if json.Unmarshal(toolsRaw, &tools) == nil {
		for _, t := range tools {
			var named struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(t, &named) == nil && named.Name != "" && f.Permits(named.Name) {
				kept = append(kept, t)
			}
		}
	}
	if len(kept) == len(tools) && tools != nil {
		return raw, false
	}
	var err error
	if r["tools"], err = json.Marshal(kept); err != nil {
		return raw, false
	}
	if m["result"], err = json.Marshal(r); err != nil {
		return raw, false
	}
	out, err := json.Marshal(m)
	if err != nil {
		return raw, false
	}
	return out, true
}

// blockedResponse builds the JSON-RPC error a client gets for a refused call.
func blockedResponse(id string, reason string) json.RawMessage {
	b, _ := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   rpcError        `json:"error"`
	}{"2.0", json.RawMessage(id), rpcError{Code: codeBlocked, Message: reason}})
	return b
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// codeBlocked is JSON-RPC "invalid params": the tool named in params is not available.
const codeBlocked = -32602
