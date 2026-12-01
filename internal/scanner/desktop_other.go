//go:build !windows

package scanner

import "context"

func observeDesktop(context.Context) desktopObservation { return desktopObservation{} }
