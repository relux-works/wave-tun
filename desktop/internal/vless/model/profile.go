package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

type Profile struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	CountryCode string            `json:"country_code,omitempty"`
	URI         string            `json:"uri"`
	Protocol    string            `json:"protocol"`
	UUID        string            `json:"uuid"`
	Host        string            `json:"host"`
	Port        int               `json:"port"`
	Security    string            `json:"security"`
	Network     string            `json:"network"`
	ServiceName string            `json:"service_name,omitempty"`
	Authority   string            `json:"authority,omitempty"`
	XHTTPHost   string            `json:"xhttp_host,omitempty"`
	XHTTPPath   string            `json:"xhttp_path,omitempty"`
	XHTTPMode   string            `json:"xhttp_mode,omitempty"`
	XHTTPExtra  string            `json:"xhttp_extra,omitempty"`
	SNI         string            `json:"sni,omitempty"`
	Fingerprint string            `json:"fingerprint,omitempty"`
	PublicKey   string            `json:"public_key,omitempty"`
	ShortID     string            `json:"short_id,omitempty"`
	Flow        string            `json:"flow,omitempty"`
	Encryption  string            `json:"encryption,omitempty"`
	SpiderX     string            `json:"spider_x,omitempty"`
	Query       map[string]string `json:"query,omitempty"`
}

// ParseXHTTPExtra decodes an xhttp "extra" query parameter fail-closed as a
// single JSON object (preserving numeric precision). Empty input returns nil.
func ParseXHTTPExtra(raw string) (map[string]any, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	decoder := json.NewDecoder(strings.NewReader(trimmed))
	decoder.UseNumber()
	var extra map[string]any
	if err := decoder.Decode(&extra); err != nil {
		return nil, fmt.Errorf("invalid xhttp extra JSON: %w", err)
	}
	if extra == nil {
		return nil, errors.New("invalid xhttp extra JSON: must be a JSON object")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("invalid xhttp extra JSON: unexpected trailing data")
	}
	return extra, nil
}

func (p Profile) Endpoint() string {
	return fmt.Sprintf("%s:%d", p.Host, p.Port)
}

func (p Profile) DisplayName() string {
	if p.Name != "" {
		return p.Name
	}
	return p.Endpoint()
}
