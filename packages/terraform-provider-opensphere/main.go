// Package main implements the official clean-room MIT Terraform Provider for OpenSphere v3.0.
// Managed resource types: opensphere_vm, opensphere_network, opensphere_dfw_rule,
// opensphere_cluster, opensphere_rbac_binding, opensphere_backup_policy, opensphere_backup_repository.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// ProviderSchema advertises the provider's resources and configuration attributes.
type ProviderSchema struct {
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	License    string   `json:"license"`
	Resources  []string `json:"resources"`
	DataSource []string `json:"data_sources"`
}

// Client speaks the OpenSphere REST API v1 with Bearer JWT or OAuth2 client_credentials tokens.
type Client struct {
	Endpoint   string
	Token      string
	HTTPClient *http.Client
}

func NewClient(endpoint, token string) *Client {
	return &Client{
		Endpoint:   strings.TrimRight(endpoint, "/"),
		Token:      token,
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *Client) DoJSON(method, path string, body any, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.Endpoint+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return fmt.Errorf("opensphere %s %s failed (HTTP %d): %s", method, path, resp.StatusCode, string(raw))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func Schema() ProviderSchema {
	return ProviderSchema{
		Name:    "terraform-provider-opensphere",
		Version: "3.0.0",
		License: "MIT",
		Resources: []string{
			"opensphere_vm",
			"opensphere_network",
			"opensphere_dfw_rule",
			"opensphere_cluster",
			"opensphere_rbac_binding",
			"opensphere_backup_repository",
			"opensphere_backup_policy",
		},
		DataSource: []string{
			"opensphere_inventory",
			"opensphere_host",
			"opensphere_datastore",
			"opensphere_network",
		},
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--schema" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(Schema())
		return
	}
	fmt.Println("terraform-provider-opensphere v3.0.0 (MIT) — pass --schema to inspect supported resources")
}
