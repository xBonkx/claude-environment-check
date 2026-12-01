package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"claude-environment-check/internal/model"
	"claude-environment-check/internal/redact"
	"claude-environment-check/internal/scanner"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scan":
		scan(os.Args[2:])
	case "serve-ui":
		serveUI(os.Args[2:])
	case "version":
		fmt.Printf("claude-env-check %s (schema %s, rules %s)\n", model.ToolVersion, model.SchemaVersion, model.RulesVersion)
	default:
		usage()
		os.Exit(2)
	}
}

func scan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	profile := fs.String("profile", "all", "direct|system-proxy|all — сетевой профиль")
	probe := fs.String("probe", "", "адрес собственного Probe-сервера")
	timeout := fs.Int("timeout", 8, "тайм-аут одной проверки в секундах")
	jsonPath := fs.String("json", "", "сохранить очищенный JSON-отчёт")
	authenticated := fs.Bool("authenticated", false, "использовать ANTHROPIC_API_KEY для дополнительной проверки аутентификации")
	doctor := fs.Bool("doctor", false, "запустить claude doctor с явного согласия пользователя")
	noFallback := fs.Bool("no-public-fallback", false, "отключить резервные публичные сервисы определения IP (сетевые проверки продолжатся)")
	_ = fs.Parse(args)
	r := scanner.New().Scan(context.Background(), model.ScanOptions{Profile: *profile, ProbeURL: *probe, TimeoutSeconds: *timeout, PublicFallback: !*noFallback, Authenticated: *authenticated, RunDoctor: *doctor})
	fmt.Printf("\nПроверка среды Claude (неофициальная)\nВес проверок с полученным результатом: %d%%\n\n", r.Coverage)
	for _, c := range r.Checks {
		fmt.Printf("%-7s %-24s %s\n", c.Status, c.Title, c.Summary)
	}
	if *jsonPath != "" {
		b, err := redact.ShareJSON(r)
		if err != nil {
			fatal(err)
		}
		if err = os.WriteFile(*jsonPath, b, 0600); err != nil {
			fatal(err)
		}
		abs, _ := filepath.Abs(*jsonPath)
		fmt.Println("\nJSON:", abs)
	}
}

func openBrowser(u string) {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		c = exec.Command("open", u)
	default:
		c = exec.Command("xdg-open", u)
	}
	_ = c.Start()
}
func usage() { fmt.Fprintln(os.Stderr, "Использование: claude-env-check <scan|serve-ui|version> [параметры]") }
func fatal(err error) {
	if err == http.ErrServerClosed {
		return
	}
	fmt.Fprintln(os.Stderr, "ошибка:", err)
	os.Exit(1)
}
