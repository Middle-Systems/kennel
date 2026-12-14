package mcpgw

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// maxEventBytes bounds one server-sent event. A larger event ends the stream rather than being
// buffered without limit.
const maxEventBytes = 16 << 20

var errEventTooLarge = errors.New("server-sent event exceeds the size limit")

// copySSE relays a text/event-stream event by event, flushing after each, so the client sees
// progress as it happens. Each event's data (one JSON-RPC message or batch) is passed to inspect
// for audit; if rewrite is non-nil and returns changed data, the event is re-emitted with the new
// data and every other field (id, event, retry, comments) kept. Unchanged events are written
// byte-for-byte as received.
func copySSE(dst io.Writer, flush func(), src io.Reader, inspect func([]byte), rewrite func([]byte) ([]byte, bool)) (int64, error) {
	br := bufio.NewReaderSize(src, 64<<10)
	var written int64
	var raw bytes.Buffer // the event exactly as received
	var data bytes.Buffer
	var other [][]byte // non-data lines, in order
	hasData := false

	emit := func() error {
		if raw.Len() == 0 {
			return nil
		}
		out := raw.Bytes()
		if hasData {
			d := data.Bytes()
			inspect(d)
			if rewrite != nil {
				if nd, changed := rewrite(d); changed {
					var b bytes.Buffer
					for _, l := range other {
						b.Write(l)
						b.WriteByte('\n')
					}
					// JSON from encoding/json has no raw newlines, so one data line suffices.
					b.WriteString("data: ")
					b.Write(nd)
					b.WriteString("\n\n")
					out = b.Bytes()
				}
			}
		}
		n, err := dst.Write(out)
		written += int64(n)
		raw.Reset()
		data.Reset()
		other = other[:0]
		hasData = false
		if err != nil {
			return err
		}
		flush()
		return nil
	}

	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			// A long line: keep reading it in pieces.
			full := append([]byte(nil), line...)
			for errors.Is(err, bufio.ErrBufferFull) {
				if raw.Len()+len(full) > maxEventBytes {
					return written, errEventTooLarge
				}
				line, err = br.ReadSlice('\n')
				full = append(full, line...)
			}
			line = full
		}
		if len(line) > 0 {
			if raw.Len()+len(line) > maxEventBytes {
				return written, errEventTooLarge
			}
			raw.Write(line)
			content := bytes.TrimRight(line, "\r\n")
			switch {
			case len(content) == 0 && (bytes.HasSuffix(line, []byte("\n")) || bytes.HasSuffix(line, []byte("\r"))):
				if e := emit(); e != nil {
					return written, e
				}
			case bytes.HasPrefix(content, []byte("data:")):
				v := bytes.TrimPrefix(content, []byte("data:"))
				v = bytes.TrimPrefix(v, []byte(" "))
				if hasData {
					data.WriteByte('\n')
				}
				data.Write(v)
				hasData = true
			default:
				other = append(other, append([]byte(nil), content...))
			}
		}
		if err != nil {
			if e := emit(); e != nil {
				return written, e
			}
			if errors.Is(err, io.EOF) {
				return written, nil
			}
			return written, err
		}
	}
}
