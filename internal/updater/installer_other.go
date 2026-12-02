//go:build !windows

package updater

import "errors"

func LaunchInstaller(string) error {
	return errors.New("Автоматическая установка обновлений пока поддерживается только в Windows x64")
}
