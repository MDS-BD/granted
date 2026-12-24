package cfaws

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/common-fate/clio"
	grantedConfig "github.com/fwdcloudsec/granted/pkg/config"
)

// loginLockPollInterval is how often a process waiting for another one's login retries the lock.
const loginLockPollInterval = 200 * time.Millisecond

// loginLockDir is the folder holding one lock file per login session. A seam for tests.
var loginLockDir = func() (string, error) {
	dir, err := grantedConfig.GrantedStateFolder()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "login-locks"), nil
}

// lockLoginSession takes an exclusive lock for one login session, shared by every
// Granted process. Tools such as Terragrunt start several credential_process calls at
// once; without the lock each finds no session and runs its own `aws login`, and
// parallel refreshes race on the refresh token. The lock is released by the returned
// function, or by the OS if the process dies.
func lockLoginSession(ctx context.Context, session string) (func(), error) {
	dir, err := loginLockDir()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("creating login lock folder: %w", err)
	}
	// Session ARNs contain ':' and '/', so the file is named after a hash.
	sum := sha256.Sum256([]byte(session))
	path := filepath.Join(dir, hex.EncodeToString(sum[:8])+".lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("opening login lock: %w", err)
	}

	waiting := false
	for {
		locked, err := tryLockFile(f)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("locking %s: %w", path, err)
		}
		if locked {
			// Closing the file releases the lock.
			return func() { _ = f.Close() }, nil
		}
		if !waiting {
			waiting = true
			clio.Infof("Waiting for another Granted process to finish signing in to %s", session)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-time.After(loginLockPollInterval):
		}
	}
}
