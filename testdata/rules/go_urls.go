package sample

import (
	"net/http"
	"strings"
)

func Fetch(rawURL string) (*http.Response, error) {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") { // want: SF001
		return nil, errBadScheme
	}
	return http.Get(rawURL)
}

func FetchChecked(rawURL string) (*http.Response, error) {
	if err := validateURL(rawURL); err != nil {
		return nil, err
	}
	client := &http.Client{CheckRedirect: noRedirect}
	return client.Get(rawURL)
}

func FetchCheckedFollows(rawURL string) (*http.Response, error) {
	if err := validateURL(rawURL); err != nil {
		return nil, err
	}
	return http.Get(rawURL) // want: SF002
}

func hasHTTPPrefix(inputURL string) bool {
	return strings.HasPrefix(inputURL, "https://") || strings.HasPrefix(inputURL, "http://")
}
