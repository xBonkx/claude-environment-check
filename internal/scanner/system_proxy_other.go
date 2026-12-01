//go:build !windows

package scanner

import (
	"errors"
	"net/http"
	"net/url"
)

func readSystemProxy() (systemProxyConfig, error) {
	return systemProxyConfig{}, errors.New("Настройки прокси Windows недоступны на этой платформе")
}

func resolveNativeProxy(systemProxyConfig, *http.Request) (*url.URL, error) {
	return nil, errors.New("WinHTTP недоступен")
}
