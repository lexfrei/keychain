//go:build darwin

package keychain

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"syscall"
	"time"
)

const (
	// securityLockTimeout outlasts a writer whose commands are slow, while a
	// stopped process holding the lock cannot hang a caller forever.
	securityLockTimeout = 2 * securityCLITimeout

	securityLockPoll = 10 * time.Millisecond
)

var errLockTimeout = errors.New("another process is still writing")

// lock excludes every other set and del of this user. Changing a split value
// takes several commands, and mu only covers this process: without the lock a del
// elsewhere could remove parts that a set is about to reference.
//
// It locks the directory of the user's keychains, which exists already and which
// other users cannot open. The path comes from the user database: $HOME may be
// unset in a daemon and names a container inside an App Sandbox.
func (s securityTool) lock() (*os.File, error) {
	dir := s.lockDir
	if dir == "" {
		current, err := user.Current()
		if err == nil {
			dir = filepath.Join(current.HomeDir, "Library", "Keychains")
		}
	}

	return lockDirectory(dir, securityLockTimeout)
}

// lockDirectory takes an exclusive flock on dir. It lasts until every copy of the
// returned file is closed, which the kernel does for a process that dies.
//
// Only a lock that stays taken is an error. Where there is nothing to lock (dir
// is missing, not readable, or on a filesystem without flock) the file is nil and
// the caller goes on without exclusion: the tool may well be able to write there,
// and refusing would leave a stored secret impossible to replace or delete.
func lockDirectory(dir string, timeout time.Duration) (*os.File, error) {
	var none *os.File

	file, err := os.Open(dir)
	if err != nil {
		return none, nil //nolint:nilerr // see above
	}

	deadline := time.Now().Add(timeout)

	for {
		err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return file, nil
		}

		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = file.Close()

			return none, nil
		}

		if time.Now().After(deadline) {
			_ = file.Close()

			return none, fmt.Errorf("keychain: darwin cli: lock %s: %w", dir, errLockTimeout)
		}

		time.Sleep(securityLockPoll)
	}
}
