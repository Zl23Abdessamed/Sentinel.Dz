package evolution

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"
)

type Client struct {
	BaseURL   string
	APIKey    string
	Instance  string
	HTTP      *http.Client
}

func NewClient(baseURL, apiKey, instance string) *Client {
	if baseURL == "" {
		baseURL = "http://localhost:8081"
	}
	return &Client{
		BaseURL:  baseURL,
		APIKey:   apiKey,
		Instance: instance,
		HTTP:     &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *Client) Configured() bool {
	return c.APIKey != "" && c.Instance != ""
}

func (c *Client) doRequest(method, path string, body interface{}) ([]byte, error) {
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("evolution: marshal: %w", err)
		}
		reqBody = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, reqBody)
	if err != nil {
		return nil, fmt.Errorf("evolution: new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("apikey", c.APIKey)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("evolution: do: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("evolution: %d: %s", resp.StatusCode, string(data))
	}
	return data, nil
}

type CreateInstanceRequest struct {
	InstanceName string `json:"instanceName"`
	Number       string `json:"number,omitempty"`
	QrCode       struct {
		Colors struct {
			Light string `json:"light"`
			Dark  string `json:"dark"`
		} `json:"colors"`
	} `json:"qrcode,omitempty"`
	Integration string `json:"integration,omitempty"`
}

func (c *Client) CreateInstance(instanceName string) ([]byte, error) {
	return c.doRequest("POST", "/instance/create", CreateInstanceRequest{
		InstanceName: instanceName,
		Integration:  "whatsapp-web",
	})
}

func (c *Client) ConnectInstance() ([]byte, error) {
	return c.doRequest("GET", "/instance/connect/"+c.Instance, nil)
}

func (c *Client) ConnectionState() ([]byte, error) {
	return c.doRequest("GET", "/instance/connectionState/"+c.Instance, nil)
}

type SetWebhookRequest struct {
	Enabled         bool     `json:"enabled"`
	URL             string   `json:"url"`
	WebhookByEvents bool     `json:"webhookByEvents"`
	WebhookBase64   bool     `json:"webhookBase64"`
	Events          []string `json:"events"`
}

func (c *Client) SetWebhook(webhookURL string, events []string) error {
	if !c.Configured() {
		return fmt.Errorf("evolution: client not configured")
	}
	_, err := c.doRequest("POST", "/webhook/set/"+c.Instance, SetWebhookRequest{
		Enabled:         true,
		URL:             webhookURL,
		WebhookByEvents: false,
		WebhookBase64:   false,
		Events:          events,
	})
	if err != nil {
		return fmt.Errorf("evolution set webhook: %w", err)
	}
	log.Printf("evolution: webhook set → %s (events=%v)", webhookURL, events)
	return nil
}

type SendTextRequest struct {
	Number      string `json:"number"`
	Text        string `json:"text"`
	Delay       int    `json:"delay,omitempty"`
	LinkPreview bool   `json:"linkPreview,omitempty"`
}

func (c *Client) SendText(number, text string) ([]byte, error) {
	return c.doRequest("POST", "/message/sendText/"+c.Instance, SendTextRequest{
		Number:      number,
		Text:        text,
		Delay:       1000,
		LinkPreview: false,
	})
}

func (c *Client) FetchMessages() ([]byte, error) {
	return c.doRequest("POST", "/chat/findMessages/"+c.Instance, map[string]any{
		"where": map[string]any{},
		"limit": 50,
	})
}

func SetupWebhook(c *Client, webhookURL string) error {
	if !c.Configured() {
		log.Printf("evolution: not configured, skipping webhook setup")
		return nil
	}
	return c.SetWebhook(webhookURL, []string{
		"MESSAGES_UPSERT",
		"CONNECTION_UPDATE",
	})
}
