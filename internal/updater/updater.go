package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	releaseAPI = "https://api.github.com/repos/xBonkx/claude-environment-check/releases/tags/nightly"
	installerName = "ClaudeEnvironmentCheck-Setup-unsigned.exe"
	checksumsName = "SHA256SUMS.txt"
	maxInstallerSize = 200 << 20
)

var versionPattern = regexp.MustCompile(`(?m)^Version:\s*v?([0-9]+\.[0-9]+\.[0-9]+)\s*$`)
var shaPattern = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

type UpdateInfo struct {
	CurrentVersion string `json:"current_version"`
	Version        string `json:"version"`
	Available      bool   `json:"available"`
	Supported      bool   `json:"supported"`
	Notes          string `json:"notes,omitempty"`
	PublishedAt    string `json:"published_at,omitempty"`
	ReleaseURL     string `json:"release_url,omitempty"`
	AssetName      string `json:"asset_name,omitempty"`
	DownloadSize   int64  `json:"download_size,omitempty"`
	downloadURL    string
	checksum       string
}

type release struct {
	Name        string `json:"name"`
	Body        string `json:"body"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
	Assets      []struct {
		Name               string `json:"name"`
		Size               int64  `json:"size"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

type Client struct {
	HTTP        *http.Client
	ReleaseAPI  string
	APIHost     string
	AssetHost   string
	AllowedHost map[string]bool
	CacheDir    string
}

func NewClient() *Client {
	return &Client{
		HTTP: &http.Client{Timeout: 25 * time.Second},
		ReleaseAPI: releaseAPI,
		APIHost: "api.github.com",
		AssetHost: "github.com",
		AllowedHost: map[string]bool{
			"api.github.com": true,
			"github.com": true,
			"release-assets.githubusercontent.com": true,
			"objects.githubusercontent.com": true,
		},
	}
}

func (c *Client) httpClient() *http.Client {
	base := c.HTTP
	if base == nil { base = &http.Client{Timeout: 25 * time.Second} }
	copy := *base
	copy.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 { return errors.New("Слишком много перенаправлений при загрузке обновления") }
		if req.URL.Scheme != "https" || !c.AllowedHost[req.URL.Hostname()] {
			return errors.New("GitHub перенаправил загрузку на недоверенный адрес")
		}
		return nil
	}
	return &copy
}

func (c *Client) allowedURL(raw string, expectedHost string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() != expectedHost || u.Fragment != "" || (expectedHost != "127.0.0.1" && expectedHost != "localhost" && u.Port() != "" && u.Port() != "443") {
		return nil, errors.New("Ссылка обновления не соответствует официальному адресу GitHub")
	}
	if !c.AllowedHost[u.Hostname()] { return nil, errors.New("Недоверенный адрес обновления") }
	return u, nil
}

func (c *Client) get(ctx context.Context, raw string, expectedHost string, limit int64) ([]byte, error) {
	if _, err := c.allowedURL(raw, expectedHost); err != nil { return nil, err }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil { return nil, err }
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ClaudeEnvironmentCheck-Updater")
	resp, err := c.httpClient().Do(req)
	if err != nil { return nil, fmt.Errorf("Не удалось получить обновление: %w", err) }
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK { return nil, fmt.Errorf("GitHub вернул HTTP %d при получении обновления", resp.StatusCode) }
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil { return nil, fmt.Errorf("Не удалось прочитать ответ GitHub: %w", err) }
	if int64(len(data)) > limit { return nil, errors.New("Ответ GitHub превышает допустимый размер") }
	return data, nil
}

func (c *Client) Check(ctx context.Context, currentVersion string) (UpdateInfo, error) {
	if c.ReleaseAPI == "" { c.ReleaseAPI = releaseAPI }
	if c.APIHost == "" { c.APIHost = "api.github.com" }
	if c.AssetHost == "" { c.AssetHost = "github.com" }
	if c.AllowedHost == nil { c.AllowedHost = NewClient().AllowedHost }
	if _, err := c.allowedURL(c.ReleaseAPI, c.APIHost); err != nil { return UpdateInfo{}, err }
	data, err := c.get(ctx, c.ReleaseAPI, c.APIHost, 2<<20)
	if err != nil { return UpdateInfo{}, err }
	var rel release
	if err := json.Unmarshal(data, &rel); err != nil { return UpdateInfo{}, fmt.Errorf("GitHub вернул некорректные сведения о релизе: %w", err) }
	match := versionPattern.FindStringSubmatch(rel.Body)
	if len(match) != 2 { return UpdateInfo{}, errors.New("В релизе не указана версия приложения") }
	version := match[1]
	if !validVersion(version) { return UpdateInfo{}, errors.New("В релизе указана некорректная версия") }
	info := UpdateInfo{
		CurrentVersion: strings.TrimPrefix(currentVersion, "v"),
		Version: version,
		Available: compareVersions(version, currentVersion) > 0,
		Supported: true,
		Notes: rel.Body,
		PublishedAt: rel.PublishedAt,
		ReleaseURL: rel.HTMLURL,
		AssetName: installerName,
	}
	var installerURL, checksumURL string
	for _, asset := range rel.Assets {
		switch asset.Name {
		case installerName:
			installerURL, info.DownloadSize = asset.BrowserDownloadURL, asset.Size
		case checksumsName:
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if installerURL == "" || checksumURL == "" { return UpdateInfo{}, errors.New("В релизе нет установщика Windows или файла контрольных сумм") }
	if info.DownloadSize <= 0 || info.DownloadSize > maxInstallerSize { return UpdateInfo{}, errors.New("Размер установщика не соответствует допустимому диапазону") }
	installer, err := c.allowedURL(installerURL, c.AssetHost)
	if err != nil { return UpdateInfo{}, err }
	checksum, err := c.allowedURL(checksumURL, c.AssetHost)
	if err != nil { return UpdateInfo{}, err }
	if c.AssetHost == "github.com" {
		prefix := "/xBonkx/claude-environment-check/releases/download/nightly/"
		if installer.Path != prefix+installerName || checksum.Path != prefix+checksumsName {
			return UpdateInfo{}, errors.New("Ссылки на файлы релиза не совпадают с ожидаемыми")
		}
	}
	checksums, err := c.get(ctx, checksumURL, c.AssetHost, 64<<10)
	if err != nil { return UpdateInfo{}, err }
	info.checksum, err = parseChecksum(string(checksums), installerName)
	if err != nil { return UpdateInfo{}, err }
	info.downloadURL = installerURL
	return info, nil
}

func (c *Client) Download(ctx context.Context, currentVersion string) (string, error) {
	info, err := c.Check(ctx, currentVersion)
	if err != nil { return "", err }
	if !info.Available { return "", fmt.Errorf("Установлена актуальная версия %s", info.CurrentVersion) }
	data, err := c.get(ctx, info.downloadURL, c.AssetHost, maxInstallerSize)
	if err != nil { return "", err }
	if int64(len(data)) != info.DownloadSize { return "", errors.New("Размер загруженного установщика не совпадает с размером релиза") }
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), info.checksum) { return "", errors.New("Контрольная сумма установщика не совпала. Файл не будет запущен") }
	dir, err := c.updateDirectory()
	if err != nil { return "", err }
	if err := os.MkdirAll(dir, 0700); err != nil { return "", fmt.Errorf("Не удалось создать каталог обновления: %w", err) }
	path := filepath.Join(dir, installerName)
	tmp, err := os.CreateTemp(dir, "update-*.tmp")
	if err != nil { return "", fmt.Errorf("Не удалось подготовить установщик: %w", err) }
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil { _ = tmp.Close(); return "", fmt.Errorf("Не удалось сохранить установщик: %w", err) }
	if err := tmp.Sync(); err != nil { _ = tmp.Close(); return "", err }
	if err := tmp.Close(); err != nil { return "", err }
	if err := os.Chmod(tmpName, 0700); err != nil { return "", err }
	_ = os.Remove(path)
	if err := os.Rename(tmpName, path); err != nil { return "", fmt.Errorf("Не удалось подготовить файл обновления: %w", err) }
	return path, nil
}

func parseChecksum(contents, name string) (string, error) {
	for _, line := range strings.Split(contents, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name && shaPattern.MatchString(fields[0]) {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", errors.New("Для установщика отсутствует корректная SHA-256 контрольная сумма")
}

func validVersion(v string) bool {
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	if len(parts) != 3 { return false }
	for _, part := range parts {
		if part == "" { return false }
		for _, r := range part { if r < '0' || r > '9' { return false } }
	}
	return true
}

func compareVersions(a, b string) int {
	parse := func(v string) [3]int64 {
		var out [3]int64
		parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
		for i := 0; i < len(parts) && i < 3; i++ { out[i], _ = strconv.ParseInt(parts[i], 10, 64) }
		return out
	}
	x, y := parse(a), parse(b)
	for i := 0; i < 3; i++ { if x[i] > y[i] { return 1 }; if x[i] < y[i] { return -1 } }
	return 0
}

func (c *Client) updateDirectory() (string, error) {
	if c.CacheDir != "" { return filepath.Join(c.CacheDir, "ClaudeEnvironmentCheck", "updates"), nil }
	base, err := os.UserCacheDir()
	if err != nil { return "", err }
	return filepath.Join(base, "ClaudeEnvironmentCheck", "updates"), nil
}

func updateDirectory() (string, error) {
	return (&Client{}).updateDirectory()
}

func InstallerPath() (string, error) {
	dir, err := updateDirectory()
	if err != nil { return "", err }
	return filepath.Join(dir, installerName), nil
}
