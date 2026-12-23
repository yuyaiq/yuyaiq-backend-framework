package openapicheck

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	yaml "github.com/oasdiff/yaml3"
)

const (
	MaxContractBytes = 1 << 20
	MaxResponseBytes = 1 << 20
	MaxProblemBytes  = 8192
	maxDepth         = 48
	maxNodes         = 16_384
)

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func readBounded(ctx context.Context, r io.Reader, max int64) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ErrCanceled
	}
	b, err := io.ReadAll(io.LimitReader(contextReader{ctx, r}, max+1))
	switch {
	case ctx.Err() != nil:
		return nil, ErrCanceled
	case err != nil:
		return nil, ErrRead
	case int64(len(b)) > max:
		return nil, ErrLimit
	}
	return b, nil
}

func saneNumber(s string) bool {
	if len(s) > 128 {
		return false
	}
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		n, err := strconv.Atoi(s[i+1:])
		return err == nil && n >= -256 && n <= 256
	}
	return true
}

// The standard jsontext decoder rejects duplicate names and malformed Unicode.
// Decode a second time without float64 conversion after checking input bounds.
func strictJSON(b []byte) (any, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(b))
	count := 0
	for {
		t, err := dec.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, ErrSyntax
		}
		count++
		if count > maxNodes || dec.StackDepth() > maxDepth {
			return nil, ErrLimit
		}
		if t.Kind() == '0' && !saneNumber(t.String()) {
			return nil, ErrLimit
		}
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var result any
	if err := d.Decode(&result); err != nil {
		return nil, ErrSyntax
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return nil, ErrSyntax
	}
	return result, nil
}

func parseContract(b []byte) (map[string]any, error) {
	if !utf8.Valid(b) {
		return nil, ErrSyntax
	}
	b = bytes.TrimLeft(b, " \t\r\n")
	if len(b) == 0 {
		return nil, ErrSyntax
	}
	var raw any
	var err error
	if b[0] == '{' || b[0] == '[' {
		raw, err = strictJSON(b)
	} else {
		var y yaml.Node
		yd := yaml.NewDecoder(bytes.NewReader(b))
		if yd.Decode(&y) != nil || len(y.Content) != 1 {
			return nil, ErrSyntax
		}
		if yd.Decode(new(yaml.Node)) != io.EOF {
			return nil, ErrSyntax
		}
		count := 0
		raw, err = yamlValue(y.Content[0], 1, &count)
	}
	if err != nil {
		return nil, err
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, ErrDocument
	}
	return m, nil
}

func yamlValue(n *yaml.Node, depth int, count *int) (any, error) {
	(*count)++
	if depth > maxDepth || *count > maxNodes {
		return nil, ErrLimit
	}
	if n.Anchor != "" || n.Alias != nil {
		return nil, ErrProfile
	}
	switch n.Kind {
	case yaml.MappingNode:
		if n.Tag != "!!map" {
			return nil, ErrProfile
		}
		m := make(map[string]any, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Anchor != "" {
				return nil, ErrProfile
			}
			if _, ok := m[key.Value]; ok {
				return nil, ErrSyntax
			}
			v, err := yamlValue(n.Content[i+1], depth+1, count)
			if err != nil {
				return nil, err
			}
			m[key.Value] = v
		}
		return m, nil
	case yaml.SequenceNode:
		if n.Tag != "!!seq" {
			return nil, ErrProfile
		}
		a := make([]any, len(n.Content))
		for i, child := range n.Content {
			v, err := yamlValue(child, depth+1, count)
			if err != nil {
				return nil, err
			}
			a[i] = v
		}
		return a, nil
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!str":
			return n.Value, nil
		case "!!null":
			return nil, nil
		case "!!bool":
			v, err := strconv.ParseBool(strings.ToLower(n.Value))
			if err == nil {
				return v, nil
			}
		case "!!int", "!!float":
			s := n.Value
			if s == "" || !json.Valid([]byte(s)) || !saneNumber(s) {
				return nil, ErrProfile
			}
			return json.Number(s), nil
		}
	}
	return nil, ErrProfile
}
