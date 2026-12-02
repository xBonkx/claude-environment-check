//go:build windows

package updater

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func LaunchInstaller(path string) error {
	expected, err := InstallerPath()
	if err != nil { return err }
	if filepath.Clean(path) != filepath.Clean(expected) {
		return fmt.Errorf("Разрешён запуск только проверенного установщика обновления")
	}
	info, err := os.Lstat(expected)
	if err != nil { return fmt.Errorf("Установщик обновления не найден: %w", err) }
	if !info.Mode().IsRegular() { return fmt.Errorf("Файл обновления не является обычным файлом") }
	cmd := exec.Command(expected)
	if err := cmd.Start(); err != nil { return fmt.Errorf("Не удалось запустить установщик: %w", err) }
	return nil
}
