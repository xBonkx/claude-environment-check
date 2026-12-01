package scanner

import (
	"context"
	"claude-environment-check/internal/model"
)

// Only local installation/process observations. No client credentials,
// command lines, log files, network traffic or account data are inspected.
type desktopObservation struct {
	processChecked bool
	processFound   bool
	fileChecked    bool
	fileFound      bool
}

func desktopCheck(ctx context.Context) model.Check {
	return desktopResult(observeDesktop(ctx))
}

func desktopResult(o desktopObservation) model.Check {
	c := model.Check{
		ID: "desktop.presence", Category: "system", Title: "Claude Desktop: наличие приложения",
		Status: model.Unknown, Weight: 0, Observed: o.processChecked || o.fileChecked,
		Source: "Локальные имена процессов и стандартные пути установки",
		Evidence: map[string]any{
			"desktop_process_checked": o.processChecked,
			"desktop_process_found": o.processFound,
			"desktop_file_checked": o.fileChecked,
			"desktop_file_found": o.fileFound,
		},
	}
	switch {
	case o.processFound || o.fileFound:
		c.Status = model.Pass
		c.Summary = "Обнаружены признаки Claude Desktop. Подлинность приложения и фактические сетевые запросы не проверялись."
	case o.processChecked || o.fileChecked:
		c.Summary = "Claude Desktop не обнаружен среди проверенных процессов и стандартных путей. Возможна другая установка."
	default:
		c.Summary = "Сведения о наличии Claude Desktop недоступны на этой платформе или проверка не выполнена."
	}
	return c
}
