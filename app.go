package main

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"strings"

	"claude-environment-check/internal/model"
	"claude-environment-check/internal/redact"
	"claude-environment-check/internal/scanner"
	"claude-environment-check/internal/updater"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	goruntime "runtime"
)

type App struct {
	ctx     context.Context
	scanner *scanner.Scanner
}

func NewApp() *App                         { return &App{scanner: scanner.New()} }
func (a *App) startup(ctx context.Context) { a.ctx = ctx; appendStartupLog("wails-startup") }
func (a *App) LogFrontendError(message string) {
	appendStartupLog("frontend-error: " + redact.Text(message))
}
func (a *App) Version() map[string]string {
	return map[string]string{"tool": model.ToolVersion, "schema": model.SchemaVersion, "rules": model.RulesVersion}
}
func (a *App) Scan(opts model.ScanOptions) model.Report { return a.scanner.Scan(a.ctx, opts) }

func (a *App) TestProxy(raw string) ([]scanner.ProxyProbeResult, error) {
	return scanner.TestExplicitProxy(a.ctx, raw)
}

func (a *App) TestClaudeStability(raw string) ([]scanner.ClaudeStabilityResult, error) {
	return scanner.TestClaudeStability(a.ctx, raw)
}

func (a *App) CheckForUpdate() (updater.UpdateInfo, error) {
	ctx := a.ctx
	if ctx == nil { ctx = context.Background() }
	info, err := updater.NewClient().Check(ctx, model.ToolVersion)
	if err != nil { return updater.UpdateInfo{}, err }
	info.Supported = isInstalledWindowsApp()
	return info, nil
}

func (a *App) DownloadUpdate() (string, error) {
	if !isInstalledWindowsApp() {
		return "", fmt.Errorf("Автообновление доступно после установки приложения через официальный установщик Windows x64")
	}
	ctx := a.ctx
	if ctx == nil { ctx = context.Background() }
	return updater.NewClient().Download(ctx, model.ToolVersion)
}

func (a *App) InstallUpdate(path string) error {
	if !isInstalledWindowsApp() {
		return fmt.Errorf("Автообновление доступно после установки приложения через официальный установщик Windows x64")
	}
	if err := updater.LaunchInstaller(path); err != nil { return err }
	if a.ctx != nil { runtime.Quit(a.ctx) }
	return nil
}

func isInstalledWindowsApp() bool {
	if goruntime.GOOS != "windows" || goruntime.GOARCH != "amd64" { return false }
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" { return false }
	executable, err := os.Executable()
	if err != nil { return false }
	root := filepath.Join(localAppData, "Programs", "ClaudeEnvironmentCheck")
	relative, err := filepath.Rel(root, executable)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) { return false }
	return true
}

// Используем системный диалог, чтобы WebView2 восстанавливал фокус после его закрытия.
func (a *App) OpenShare() (string, error) {
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Открыть локальный отчёт диагностики", Filters: []runtime.FileFilter{{DisplayName: "Отчёты диагностики (JSON / HTML)", Pattern: "*.json;*.html"}}})
	if err != nil || path == "" {
		return "", err
	}
	return readShareFile(path)
}

const maxShareBytes = 2 << 20

func readShareFile(path string) (string, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".json" && ext != ".html" {
		return "", fmt.Errorf("Выберите отчёт JSON или HTML")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("Не удалось прочитать выбранный файл отчёта")
	}
	if info.Size() > maxShareBytes {
		return "", fmt.Errorf("Размер отчёта превышает 2 МиБ")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("Не удалось открыть выбранный файл отчёта")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxShareBytes+1))
	if err != nil {
		return "", fmt.Errorf("Не удалось прочитать отчёт")
	}
	if len(data) > maxShareBytes {
		return "", fmt.Errorf("Размер отчёта превышает 2 МиБ")
	}
	if len(data) == 0 {
		return "", fmt.Errorf("Файл отчёта пуст")
	}
	return string(data), nil
}

func (a *App) SaveShare(format string, content string) (string, error) {
	if format != "json" && format != "html" {
		return "", fmt.Errorf("Формат отчёта не поддерживается")
	}
	if len(content) == 0 || len(content) > maxShareBytes {
		return "", fmt.Errorf("Размер отчёта должен быть не более 2 МиБ")
	}
	if format == "json" && !json.Valid([]byte(content)) {
		return "", fmt.Errorf("Некорректный формат JSON")
	}
	ext := "." + format
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{Title: "Сохранить обезличенный отчёт", DefaultFilename: "claude-environment-report" + ext, Filters: []runtime.FileFilter{{DisplayName: strings.ToUpper(format) + " — отчёт", Pattern: "*" + ext}}})
	if err != nil || path == "" {
		return path, err
	}
	if filepath.Ext(path) == "" {
		path += ext
	}
	if !strings.EqualFold(filepath.Ext(path), ext) {
		return "", fmt.Errorf("Расширение файла должно быть %s", ext)
	}
	return path, os.WriteFile(path, []byte(content), 0600)
}

func (a *App) ExportJSON(report model.Report) (string, error) {
	data, err := redact.ShareJSON(report)
	if err != nil {
		return "", err
	}
	return a.SaveShare("json", string(data))
}
func (a *App) ExportHTML(report model.Report) (string, error) {
	data, err := redact.ShareJSON(report)
	if err != nil {
		return "", err
	}
	doc := "<!doctype html><html lang=ru><meta charset=utf-8><title>Отчёт диагностики среды</title><h1>Отчёт диагностики среды</h1><pre>" + html.EscapeString(string(data)) + "</pre></html>"
	return a.SaveShare("html", doc)
}
func (a *App) OpenURL(raw string) error {
	if !strings.HasPrefix(raw, "https://") {
		return fmt.Errorf("Разрешены только HTTPS-ссылки")
	}
	runtime.BrowserOpenURL(a.ctx, raw)
	return nil
}
