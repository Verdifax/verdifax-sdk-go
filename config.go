package verdifax

import (
	"net/http"
	"os"
	"strconv"
	"time"
)

// FromEnv constructs a Client using the canonical Verdifax SDK
// environment variables. The Python SDK exposes the same factory
// shape; the variable names are identical so a polyglot deployment
// can share a single .env file across SDK languages.
//
// Variables consumed:
//
//	VERDIFAX_BASE_URL    base URL, read first
//	VERDIFAX_API_URL     base URL, read when VERDIFAX_BASE_URL is unset
//	                     (defaults to https://api.verdifax.com)
//	VERDIFAX_API_KEY     X-Verdifax-Key value (required for authed endpoints)
//	VERDIFAX_TIMEOUT_MS  per-request timeout in ms (defaults to 90000)
//	VERDIFAX_USER_AGENT  override the default User-Agent string
//	VERDIFAX_MAX_RETRIES retry budget for idempotent GETs (defaults to 3;
//	                     0 turns retries off)
//
// Returns an error when VERDIFAX_TIMEOUT_MS or VERDIFAX_MAX_RETRIES
// is set to a non-integer.
//
// An optional override, as Python's from_env takes, beats the
// environment field by field: each field of the override that is not its
// zero value is used instead of the environment's value (BaseURL, APIKey,
// Timeout, UserAgent, MaxRetries, RetryBaseDelay, HTTPClient and
// SigningKey). FromEnv() with no override reads only the environment.
// More than one override is an error.
func FromEnv(overrides ...Config) (*Client, error) {
	if len(overrides) > 1 {
		return nil, invalidf("verdifax: FromEnv takes at most one override Config, got %d", len(overrides))
	}
	baseURL := os.Getenv("VERDIFAX_BASE_URL")
	if baseURL == "" {
		baseURL = os.Getenv("VERDIFAX_API_URL")
	}
	cfg := Config{
		BaseURL:   baseURL,
		APIKey:    os.Getenv("VERDIFAX_API_KEY"),
		UserAgent: os.Getenv("VERDIFAX_USER_AGENT"),
	}

	if v := os.Getenv("VERDIFAX_TIMEOUT_MS"); v != "" {
		ms, err := strconv.Atoi(v)
		if err != nil {
			return nil, invalidf("verdifax: VERDIFAX_TIMEOUT_MS=%q is not an integer: %w", v, err)
		}
		cfg.Timeout = time.Duration(ms) * time.Millisecond
	}

	if v := os.Getenv("VERDIFAX_MAX_RETRIES"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, invalidf("verdifax: VERDIFAX_MAX_RETRIES=%q is not an integer: %w", v, err)
		}
		cfg.MaxRetries = n
		if n == 0 {
			// In Config, zero means the default and negative means off.
			cfg.MaxRetries = -1
		}
	}

	if len(overrides) == 1 {
		applyOverride(&cfg, overrides[0])
	}
	return NewClient(cfg)
}

// applyOverride sets each field of over that is not its zero value on cfg.
func applyOverride(cfg *Config, over Config) {
	if over.BaseURL != "" {
		cfg.BaseURL = over.BaseURL
	}
	if over.APIKey != "" {
		cfg.APIKey = over.APIKey
	}
	if over.HTTPClient != nil {
		cfg.HTTPClient = over.HTTPClient
	}
	if over.Timeout != 0 {
		cfg.Timeout = over.Timeout
	}
	if over.UserAgent != "" {
		cfg.UserAgent = over.UserAgent
	}
	if over.MaxRetries != 0 {
		cfg.MaxRetries = over.MaxRetries
	}
	if over.RetryBaseDelay != 0 {
		cfg.RetryBaseDelay = over.RetryBaseDelay
	}
	if over.SigningKey != nil {
		cfg.SigningKey = over.SigningKey
	}
}

// applyRetry wraps an http.Client's transport with the canonical
// retry middleware. Used by NewClient when MaxRetries > 0.
func applyRetry(base *http.Client, maxRetries int, retryBaseDelay time.Duration) *http.Client {
	if base == nil {
		base = &http.Client{}
	}
	if maxRetries <= 0 {
		return base
	}
	transport := base.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	out := *base
	out.Transport = &retryTransport{
		next:       transport,
		maxRetries: maxRetries,
		baseDelay:  retryBaseDelay,
	}
	return &out
}
