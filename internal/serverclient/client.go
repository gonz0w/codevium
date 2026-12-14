// SPDX-License-Identifier: BSD-3-Clause
// Package serverclient implements the existing production server content contract.
// It has no SQLite, DB credential, provider or suite-tool dependency.
package serverclient

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

type Client struct {
	actor     string // Canonical identity of the existing mTLS leaf; never an Admin request field.
	endpoint  string
	http      *http.Client
	transport *http.Transport
}

type Configuration struct {
	ClientCertificate string `json:"client_certificate"`
	ClientKey         string `json:"client_key"`
	Endpoint          string `json:"endpoint"`
	RootCA            []byte `json:"root_ca"`
	Schema            string `json:"schema"`
}

func Open(path string) (*Client, error) {
	b, err := security.ReadPrivate(path, 2<<20)
	if err != nil {
		return nil, errors.New("private client configuration unavailable")
	}
	var cfg Configuration
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil {
		return nil, errors.New("invalid client configuration")
	}
	canonical, err := source.Canonical(cfg)
	if err != nil || !bytes.Equal(canonical, b) || cfg.Schema != "codevium.client-config/v1" {
		return nil, errors.New("invalid client configuration")
	}
	cert, err := security.ReadPrivate(cfg.ClientCertificate, 65536)
	if err != nil {
		return nil, errors.New("private client certificate unavailable")
	}
	key, err := security.ReadPrivate(cfg.ClientKey, 65536)
	if err != nil {
		return nil, errors.New("private client key unavailable")
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("invalid client certificate/key")
	}
	return New(cfg.Endpoint, cfg.RootCA, pair)
}

func New(endpoint string, rootCA []byte, certificate tls.Certificate) (*Client, error) {
	u, err := parseClientOrigin(endpoint)
	if err != nil {
		return nil, err
	}
	if len(rootCA) == 0 || len(rootCA) > 1<<20 {
		return nil, errors.New("invalid server root CA")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootCA) {
		return nil, errors.New("invalid server root CA")
	}
	if len(certificate.Certificate) == 0 {
		return nil, errors.New("client identity required")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, errors.New("invalid client certificate")
	}
	actor, err := security.Identity(leaf)
	if err != nil {
		return nil, errors.New("canonical client identity required")
	}
	signer, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("client signing key required")
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	expected, keyErr := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil || keyErr != nil || !bytes.Equal(public, expected) {
		return nil, errors.New("client certificate/key mismatch")
	}
	t := &http.Transport{Proxy: nil, DisableCompression: true, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: 16384, MaxConnsPerHost: 2, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"}}}
	return &Client{actor: actor, endpoint: "https://" + u.Host, transport: t, http: &http.Client{Transport: BoundDispatch(t), Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func parseClientOrigin(endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.Opaque != "" || u.RawPath != "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("explicit HTTPS origin required")
	}
	return u, nil
}

func (c *Client) Close() {
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

func (c *Client) get(ctx context.Context, path, contentType string, maximum int64) ([]byte, string, http.Header, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+path, nil)
	if err != nil {
		return nil, "", nil, errors.New("invalid read request")
	}
	response, err := c.http.Do(r)
	if err != nil {
		return nil, "", nil, errors.New("server read unavailable")
	}
	defer response.Body.Close()
	return readResponse(response, contentType, maximum)
}

func readResponse(response *http.Response, contentType string, maximum int64) ([]byte, string, http.Header, error) {
	if response.StatusCode != http.StatusOK {
		return nil, "", nil, fmt.Errorf("server read returned HTTP %d", response.StatusCode)
	}
	if len(response.Header.Values("Codevium-Incarnation")) != 1 || !source.ValidID(response.Header.Get("Codevium-Incarnation"), 64) || len(response.Header.Values("Content-Type")) != 1 || response.Header.Get("Content-Type") != contentType || response.Header.Get("Content-Encoding") != "" || len(response.TransferEncoding) != 0 || response.ContentLength < 0 || response.ContentLength > maximum {
		return nil, "", nil, errors.New("invalid server read framing")
	}
	b, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	if err != nil || int64(len(b)) != response.ContentLength || int64(len(b)) > maximum {
		return nil, "", nil, errors.New("incomplete or oversized server read")
	}
	return b, response.Header.Get("Codevium-Incarnation"), response.Header, nil
}

// UploadUnresolved means a dispatched upload has no verified success response.
// It is not proof of rollback. Resolve the original project/principal/request
// receipt before deciding what to do; this client never resubmits the upload.
type UploadUnresolved struct {
	RequestID string
}

func (e *UploadUnresolved) Error() string {
	return "upload outcome unresolved; query the original receipt " + e.RequestID
}

type UploadResult struct {
	CurrentIncarnation string        `json:"current_incarnation"`
	Replayed           bool          `json:"replayed"`
	Response           wire.Response `json:"response"`
}

// PutBlob publishes bounded bytes through the existing content API. All request
// identity/expiry/incarnation inputs are explicit and must be retained by the
// caller before dispatch. It neither creates a request key nor infers retry
// authority. The caller must not mutate body during this call.
func (c *Client) PutBlob(ctx context.Context, project, request, incarnation string, expiresUnix int64, body []byte) (UploadResult, error) {
	var result UploadResult
	if !source.ValidID(project, 32) || !source.ValidID(request, 32) || !source.ValidID(incarnation, 64) || expiresUnix < 1 || len(body) > 32<<20 {
		return result, errors.New("invalid upload selection")
	}
	id := source.ID("blob", body)
	r, err := http.NewRequestWithContext(ctx, http.MethodPut, c.endpoint+"/v1/projects/"+project+"/content/"+id, bytes.NewReader(body))
	if err != nil {
		return result, errors.New("invalid upload request")
	}
	// Do not expose body replay to redirects or transport retry machinery.
	r.GetBody = nil
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("Codevium-Request-ID", request)
	r.Header.Set("Codevium-Expires-Unix", strconv.FormatInt(expiresUnix, 10))
	r.Header.Set("Codevium-Incarnation", incarnation)
	response, err := c.http.Do(r)
	if err != nil {
		return result, &UploadUnresolved{request}
	}
	defer response.Body.Close()
	b, current, headers, err := readResponse(response, "application/json", wire.MaxResponse)
	if err != nil || len(headers.Values("Codevium-Replayed")) != 1 || headers.Get("Codevium-Replayed") != "true" && headers.Get("Codevium-Replayed") != "false" {
		return result, &UploadUnresolved{request}
	}
	var saved wire.Response
	var data struct {
		ID     string `json:"id"`
		Length int64  `json:"byte_length"`
	}
	replayed := headers.Get("Codevium-Replayed") == "true"
	if source.DecodeCanonical(b, &saved) != nil || saved.Schema != "codevium.responses/v1" || saved.RequestID != request || saved.Category != "ok" || saved.Incarnation != incarnation ||
		saved.NextAction != nil || saved.Reason != nil || saved.Versions != (wire.Versions{}) || source.DecodeCanonical(saved.Data, &data) != nil || data.ID != id || data.Length != int64(len(body)) || !replayed && current != incarnation {
		return result, &UploadUnresolved{request}
	}
	return UploadResult{current, replayed, saved}, nil
}

type Project struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	SourceProfile string `json:"source_profile"`
}
type ProjectPage struct {
	Schema     string    `json:"schema"`
	Projects   []Project `json:"projects"`
	NextCursor *string   `json:"next_cursor"`
}

func (c *Client) Projects(ctx context.Context, limit int, after string) (ProjectPage, string, error) {
	var page ProjectPage
	if limit < 1 || limit > 32 || after != "" && !source.ValidID(after, 32) {
		return page, "", errors.New("invalid project page selection")
	}
	path := "/v1/projects?limit=" + strconv.Itoa(limit)
	if after != "" {
		path += "&after=" + after
	}
	b, inc, _, err := c.get(ctx, path, "application/json", wire.MaxResponse)
	if err != nil {
		return page, "", err
	}
	if _, err = wire.Normalize(b); err != nil {
		return page, "", errors.New("invalid project page JSON")
	}
	if source.DecodeCanonical(b, &page) != nil || page.Schema != "codevium.projects/v1" || page.Projects == nil || len(page.Projects) > limit {
		return page, "", errors.New("invalid project page")
	}
	last := after
	for _, p := range page.Projects {
		if !source.ValidID(p.ID, 32) || p.ID <= last || len(p.Name) == 0 || len(p.Name) > 128 || strings.ContainsRune(p.Name, 0) || p.SourceProfile != source.ServerSourceProfile {
			return page, "", errors.New("invalid project entry")
		}
		last = p.ID
	}
	if page.NextCursor != nil && (len(page.Projects) != limit || *page.NextCursor != last) {
		return page, "", errors.New("invalid project cursor")
	}
	return page, inc, nil
}

type Receipt struct {
	Schema    string         `json:"schema"`
	RequestID string         `json:"request_id"`
	State     string         `json:"state"`
	Response  *wire.Response `json:"response"`
	Status    *int           `json:"status"`
}

func (c *Client) Receipt(ctx context.Context, project, request string) (Receipt, string, error) {
	var receipt Receipt
	if !source.ValidID(project, 32) || !source.ValidID(request, 32) {
		return receipt, "", errors.New("invalid project/request identity")
	}
	b, inc, _, err := c.get(ctx, "/v1/projects/"+project+"/receipts/"+request, "application/json", wire.MaxResponse)
	if err != nil {
		return receipt, "", err
	}
	if _, err = wire.Normalize(b); err != nil {
		return receipt, "", errors.New("invalid receipt JSON")
	}
	if source.DecodeCanonical(b, &receipt) != nil || receipt.Schema != "codevium.receipt-query/v1" || receipt.RequestID != request {
		return receipt, "", errors.New("mismatched receipt query")
	}
	switch receipt.State {
	case "unknown":
		if receipt.Response != nil || receipt.Status != nil {
			return receipt, "", errors.New("invalid unknown receipt")
		}
	case "committed":
		if receipt.Response == nil || receipt.Status == nil || *receipt.Status < 200 || *receipt.Status > 599 || receipt.Response.Schema != "codevium.responses/v1" || receipt.Response.RequestID != request || !source.ValidID(receipt.Response.Incarnation, 64) || (*receipt.Status == 200) != (receipt.Response.Category == "ok") {
			return receipt, "", errors.New("invalid committed receipt")
		}
	default:
		return receipt, "", errors.New("unknown receipt state")
	}
	return receipt, inc, nil
}

func (c *Client) Blob(ctx context.Context, project, id string) ([]byte, string, error) {
	return c.blob(ctx, project, id, 32<<20)
}

// ReadBlob bounds the response before allocating and checks its typed identity.
func (c *Client) ReadBlob(ctx context.Context, project, id string, maximum int64) ([]byte, string, error) {
	if maximum < 0 || maximum > 32<<20 {
		return nil, "", errors.New("invalid blob response bound")
	}
	return c.blob(ctx, project, id, maximum)
}

func (c *Client) blob(ctx context.Context, project, id string, maximum int64) ([]byte, string, error) {
	if !source.ValidID(project, 32) || !source.ValidID(id, 64) {
		return nil, "", errors.New("invalid project/blob identity")
	}
	b, inc, headers, err := c.get(ctx, "/v1/projects/"+project+"/content/"+id, "application/octet-stream", maximum)
	if err != nil {
		return nil, "", err
	}
	if len(headers.Values("ETag")) != 1 || headers.Get("ETag") != `"`+id+`"` || source.ID("blob", b) != id {
		return nil, "", errors.New("blob identity verification failed")
	}
	return b, inc, nil
}
