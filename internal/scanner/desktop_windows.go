//go:build windows

package scanner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func observeDesktop(ctx context.Context) desktopObservation {
	var o desktopObservation
	if ctx.Err() != nil {
		return o
	}
	// The snapshot contains process names, not command lines or connections.
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err == nil {
		defer windows.CloseHandle(h)
		var entry windows.ProcessEntry32
		entry.Size = uint32(unsafe.Sizeof(entry))
		for err = windows.Process32First(h, &entry); err == nil; err = windows.Process32Next(h, &entry) {
			if ctx.Err() != nil {
				return o
			}
			if strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), "Claude.exe") {
				o.processFound = true
				o.processChecked = true
				break
			}
		}
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			o.processChecked = true
		}
	}
	// A negative result is deliberately inconclusive (MSIX and custom paths).
	for _, base := range []string{os.Getenv("LOCALAPPDATA"), os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")} {
		if ctx.Err() != nil {
			return o
		}
		if !filepath.IsAbs(base) || strings.HasPrefix(base, `\\`) {
			continue
		}
		for _, rel := range []string{`AnthropicClaude\Claude.exe`, `Programs\Claude\Claude.exe`, `Claude\Claude.exe`} {
			info, err := os.Stat(filepath.Join(base, rel))
			if err == nil {
				o.fileChecked = true
				if info.Mode().IsRegular() {
					o.fileFound = true
					return o
				}
			} else if errors.Is(err, os.ErrNotExist) {
				o.fileChecked = true
			}
		}
	}
	return o
}
