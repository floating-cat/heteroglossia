package updater

import (
	"time"
)

const day = 24 * time.Hour

func StartUpdateCron(f func()) {
	f()
	for range time.Tick(day) {
		f()
	}
}
