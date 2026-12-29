//go:build darwin

package keychain

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type storedItem struct {
	service, account, value, comment string
}

// fakeSecurity is an in-memory security(1): it takes the argv and standard input
// a real run would get, so a test sees both what is exposed and what is stored.
type fakeSecurity struct {
	t        *testing.T
	notFound error
	lockDir  string
	mu       sync.Mutex
	items    []storedItem
	calls    []spawnCall

	// before runs ahead of each command and can fail it or change the store the
	// way another process would.
	before func(command []string) error
}

func newFakeSecurity(t *testing.T) *fakeSecurity {
	t.Helper()

	return &fakeSecurity{t: t, notFound: exitStatus(t, securityCLINotFound), lockDir: t.TempDir()}
}

func (f *fakeSecurity) tool() securityTool {
	return securityTool{spawn: f.spawn, lockDir: f.lockDir}
}

func (f *fakeSecurity) spawn(held *os.File, stdin string, args ...string) ([]byte, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, spawnCall{stdin: stdin, args: args, held: held})
	f.mu.Unlock()

	command := args
	if args[0] == securityInteractive {
		if len(stdin) > securityCLILineMax || strings.Contains(stdin, "\n") {
			f.t.Errorf("stdin command of %d bytes does not fit one line of the tool", len(stdin))
		}

		command = splitSecurityLine(stdin)
	}

	if f.before != nil {
		err := f.before(command)
		if err != nil {
			return nil, nil, err
		}
	}

	return f.run(command)
}

func (f *fakeSecurity) run(command []string) ([]byte, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	flags := map[string]string{}
	printValue := false

	for i := 1; i < len(command); i++ {
		switch {
		case command[i] == "-U":
		case command[i] == "-w" && command[0] == findGenericPassword:
			printValue = true
		default:
			flags[command[i]] = command[i+1]
			i++
		}
	}

	account, byAccount := flags["-a"]
	index := slices.IndexFunc(f.items, func(item storedItem) bool {
		return item.service == flags["-s"] && (!byAccount || item.account == account)
	})

	if command[0] == addGenericPassword {
		if index < 0 {
			f.items = append(f.items, storedItem{service: flags["-s"], account: account})
			index = len(f.items) - 1
		}

		f.items[index].value = flags["-w"]

		// An update that names no comment keeps the old one, as the tool does.
		if comment, ok := flags["-j"]; ok {
			f.items[index].comment = comment
		}

		return nil, nil, nil
	}

	if index < 0 {
		return nil, nil, f.notFound
	}

	item := f.items[index]

	if command[0] == deleteGenericPassword {
		f.items = slices.Delete(f.items, index, index+1)

		return nil, nil, nil
	}

	if printValue {
		return []byte(item.value + "\n"), nil, nil
	}

	return []byte("attributes:\n    \"icmt\"<blob>=\"" + item.comment + "\"\n    \"svce\"<blob>=\"" + item.service + "\"\n"), nil, nil
}

// assertNoSecretInArgv looks for any fragment of the secret, raw or encoded, so
// a value cut into pieces is caught as well as a whole one.
func (f *fakeSecurity) assertNoSecretInArgv(secret []byte) {
	f.t.Helper()

	assertNoSecretInArgv(f.t, f.calls, secret)
}

func assertNoSecretInArgv(t *testing.T, calls []spawnCall, secret []byte) {
	t.Helper()

	const window = 12

	for _, form := range []string{string(secret), base64.StdEncoding.EncodeToString(secret)} {
		fragments := map[string]bool{}
		for i := 0; i+window <= len(form); i++ {
			fragments[form[i:i+window]] = true
		}

		for _, call := range calls {
			for _, arg := range call.args {
				for i := 0; i+window <= len(arg); i++ {
					if fragments[arg[i:i+window]] {
						t.Fatalf("%s: a %d-byte argv element carries part of the secret", call.args[0], len(arg))
					}
				}
			}
		}
	}
}

func splitSecurityLine(line string) []string {
	var (
		args    []string
		current strings.Builder
		quoted  bool
		open    bool
	)

	for i := 0; i < len(line); i++ {
		switch char := line[i]; {
		case char == '\\':
			i++
			current.WriteByte(line[i])
		case char == '"':
			quoted, open = !quoted, true
		case char == ' ' && !quoted:
			args = append(args, current.String())
			current.Reset()

			open = false
		default:
			current.WriteByte(char)

			open = true
		}
	}

	if open {
		args = append(args, current.String())
	}

	return args
}

// cliBackend puts a securityTool behind the public API, so the shared contract
// can run over a spawn the test controls.
type cliBackend struct {
	tool securityTool
}

func (b cliBackend) set(service, account string, secret []byte, _ config) error {
	return b.tool.set(service, account, secret)
}

func (b cliBackend) get(service, account string, _ config) ([]byte, error) {
	return b.tool.get(service, account)
}

func (b cliBackend) del(service, account string, _ config) error {
	return b.tool.del(service, account)
}

func mustSet(t *testing.T, tool securityTool, service, account string, secret []byte) {
	t.Helper()

	err := tool.set(service, account, secret)
	if err != nil {
		t.Fatalf("set %d bytes: %v", len(secret), err)
	}
}

func assertStored(t *testing.T, tool securityTool, service, account string, want []byte) {
	t.Helper()

	got, err := tool.get(service, account)
	if err != nil {
		t.Fatalf("get: %v", err)
	}

	if !bytes.Equal(got, want) {
		t.Fatalf("get returned %d bytes that differ from the %d stored", len(got), len(want))
	}
}

func TestCLIContractOnFakeTool(t *testing.T) {
	fake := newFakeSecurity(t)
	useBackend(t, cliBackend{tool: fake.tool()})

	runContract(t, New(), "svc")

	if len(fake.items) != 0 {
		t.Errorf("%d items outlived the contract's deletes", len(fake.items))
	}
}

// TestCLISecretNeverReachesArgv covers both reasons a value cannot take the
// one-line route: its length, and a key that one line cannot carry.
func TestCLISecretNeverReachesArgv(t *testing.T) {
	t.Parallel()

	fits := largestStdinSecret(t, "svc", "acct")

	tests := []struct {
		name    string
		service string
		account string
		size    int
	}{
		{"empty", "svc", "acct", 0},
		{"empty under a newline key", "sv\nc", "acct", 0},
		{"short", "svc", "acct", 64},
		{"largest on one line", "svc", "acct", fits},
		{"one byte past one line", "svc", "acct", fits + 1},
		{"16 KB", "svc", "acct", 16 * 1024},
		{"1 MB", "svc", "acct", 1024 * 1024},
		{"newline in service", "sv\nc", "acct", 64},
		{"newline in account", "svc", "ac\nct", 64},
		{"16 KB under a newline key", "sv\nc", "ac\nct", 16 * 1024},
		{"key longer than one line", strings.Repeat("s", 5000), "acct", 64},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeSecurity(t)
			first, second := patternBytes(tt.size), patternBytes(tt.size + 1)[1:]

			for _, secret := range [][]byte{first, second} {
				mustSet(t, fake.tool(), tt.service, tt.account, secret)
				assertStored(t, fake.tool(), tt.service, tt.account, secret)
			}

			err := fake.tool().del(tt.service, tt.account)
			if err != nil {
				t.Fatalf("del: %v", err)
			}

			fake.assertNoSecretInArgv(first)
			fake.assertNoSecretInArgv(second)

			if len(fake.items) != 0 {
				t.Errorf("%d items left after delete", len(fake.items))
			}
		})
	}
}

// TestCLIReadsAndRewritesAWholeItem covers items stored before values were
// split: the whole base64 in one item, whatever its length.
func TestCLIReadsAndRewritesAWholeItem(t *testing.T) {
	t.Parallel()

	fake := newFakeSecurity(t)
	old, next := patternBytes(5466), patternBytes(6000)
	whole := base64.StdEncoding.EncodeToString(old)
	fake.items = []storedItem{{service: "svc", account: "acct", value: whole}}

	assertStored(t, fake.tool(), "svc", "acct", old)
	mustSet(t, fake.tool(), "svc", "acct", next)
	assertStored(t, fake.tool(), "svc", "acct", next)
	fake.assertNoSecretInArgv(next)

	for _, item := range fake.items {
		if item.value == whole {
			t.Error("the old value is still stored")
		}
	}
}

func TestCLIReplaceLeavesNoOldParts(t *testing.T) {
	t.Parallel()

	fake := newFakeSecurity(t)

	for _, step := range []struct{ size, items int }{
		{16 * 1024, 7}, {5000, 3}, {10, 1}, {5000, 3}, {16 * 1024, 7},
	} {
		secret := patternBytes(step.size)
		mustSet(t, fake.tool(), "svc", "acct", secret)
		assertStored(t, fake.tool(), "svc", "acct", secret)

		if len(fake.items) != step.items {
			t.Errorf("%d items after storing %d bytes, want %d", len(fake.items), step.size, step.items)
		}
	}
}

// TestCLIInterruptedSetKeepsTheOldValue fails a replacement at each command up
// to the one that commits it. The failing process may be gone, so the store is
// checked as another process would find it.
func TestCLIInterruptedSetKeepsTheOldValue(t *testing.T) {
	t.Parallel()

	old := patternBytes(8000)

	for failAt := range 6 {
		for _, crash := range []bool{false, true} {
			fake := newFakeSecurity(t)
			mustSet(t, fake.tool(), "svc", "acct", old)

			seen := 0
			fake.before = func([]string) error {
				seen++
				if seen-1 == failAt || (crash && seen-1 > failAt) {
					return errSpawnFailed
				}

				return nil
			}

			err := fake.tool().set("svc", "acct", patternBytes(9000))
			if !errors.Is(err, errSpawnFailed) {
				t.Fatalf("set failing at command %d = %v, want the tool's error", failAt, err)
			}

			fake.before = nil
			assertStored(t, fake.tool(), "svc", "acct", old)

			if !crash && len(fake.items) != 4 {
				t.Errorf("failure at command %d left %d items, want the 4 of the old value", failAt, len(fake.items))
			}

			err = fake.tool().del("svc", "acct")
			if err != nil || len(fake.items) != 0 {
				t.Errorf("del = %v with %d items left, want none", err, len(fake.items))
			}
		}
	}
}

// TestCLIEveryFailureIsReported fails each command of a write in turn. A failure
// kept from the caller means a secret that was not stored or not removed.
func TestCLIEveryFailureIsReported(t *testing.T) {
	t.Parallel()

	put := func(size int) func(securityTool) error {
		return func(tool securityTool) error { return tool.set("svc", "acct", patternBytes(size)) }
	}

	tests := []struct {
		name     string
		stored   int
		write    func(securityTool) error
		commands int
	}{
		{"whole into nothing", 0, put(8), 2},
		{"whole over split", 8000, put(8), 5},
		{"split into nothing", 0, put(9000), 6},
		{"split over split", 8000, put(9000), 9},
		{"delete split", 8000, func(tool securityTool) error { return tool.del("svc", "acct") }, 5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			for failAt := range tt.commands + 1 {
				fake := newFakeSecurity(t)
				if tt.stored > 0 {
					mustSet(t, fake.tool(), "svc", "acct", patternBytes(tt.stored))
				}

				seen := 0
				fake.before = func([]string) error {
					seen++
					if seen-1 == failAt {
						return errSpawnFailed
					}

					return nil
				}

				err := tt.write(fake.tool())

				// The run past the last command proves that the count is right.
				if failAt == tt.commands {
					if err != nil || seen != tt.commands {
						t.Errorf("undisturbed write = %v after %d commands, want %d", err, seen, tt.commands)
					}
				} else if !errors.Is(err, errSpawnFailed) {
					t.Errorf("failure of command %d was reported as %v", failAt, err)
				}
			}
		})
	}
}

func TestCLIWritesStopWhenTheLockStaysTaken(t *testing.T) {
	t.Parallel()

	fake := newFakeSecurity(t)

	held, err := lockDirectory(fake.lockDir, 0)
	if err != nil {
		t.Fatalf("lock: %v", err)
	}

	defer held.Close()

	// The bubble's clock skips the wait.
	synctest.Test(t, func(t *testing.T) {
		err := fake.tool().set("svc", "acct", []byte("v"))
		if !errors.Is(err, errLockTimeout) {
			t.Errorf("set = %v, want errLockTimeout", err)
		}

		err = fake.tool().del("svc", "acct")
		if !errors.Is(err, errLockTimeout) {
			t.Errorf("del = %v, want errLockTimeout", err)
		}
	})

	if len(fake.calls) != 0 {
		t.Errorf("security ran %d times without the lock", len(fake.calls))
	}
}

// TestCLIHeaderWriteReportedAsFailed covers a commit that lands although the
// tool reports a failure: the parts it now references must survive.
func TestCLIHeaderWriteReportedAsFailed(t *testing.T) {
	t.Parallel()

	for _, lookupFails := range []bool{false, true} {
		fake := newFakeSecurity(t)
		secret := patternBytes(8000)
		landed := false

		fake.before = func(command []string) error {
			if command[0] == addGenericPassword && slices.Contains(command, "svc") {
				_, _, _ = fake.run(command)
				landed = true

				return errSpawnFailed
			}

			if landed && lookupFails && command[0] == findGenericPassword {
				return errSpawnFailed
			}

			return nil
		}

		err := fake.tool().set("svc", "acct", secret)
		if !errors.Is(err, errSpawnFailed) {
			t.Fatalf("set = %v, want the tool's error", err)
		}

		fake.before = nil
		assertStored(t, fake.tool(), "svc", "acct", secret)
	}
}

// TestCLIKeysDoNotShareParts: del removes every part stored for its key, so a
// name shared by two keys would destroy the other secret.
func TestCLIKeysDoNotShareParts(t *testing.T) {
	t.Parallel()

	keys := [][2]string{{"a", "bc"}, {"ab", "c"}, {"a", "c"}, {"b", "bc"}}
	fake := newFakeSecurity(t)

	for i, key := range keys {
		mustSet(t, fake.tool(), key[0], key[1], patternBytes(8000+i))
	}

	err := fake.tool().del(keys[0][0], keys[0][1])
	if err != nil {
		t.Fatalf("del: %v", err)
	}

	for i, key := range keys[1:] {
		assertStored(t, fake.tool(), key[0], key[1], patternBytes(8001+i))
	}
}

func TestCLIGetDuringReplaceReadsTheNewValue(t *testing.T) {
	t.Parallel()

	fake := newFakeSecurity(t)
	next := patternBytes(9000)
	mustSet(t, fake.tool(), "svc", "acct", patternBytes(8000))

	fake.before = func(command []string) error {
		if command[0] == findGenericPassword && !slices.Contains(command, "svc") {
			fake.before = nil
			mustSet(t, fake.tool(), "svc", "acct", next)
		}

		return nil
	}

	assertStored(t, fake.tool(), "svc", "acct", next)
}

// TestCLIWritesHoldTheLock checks the lock at every command of a set and a del.
// Losing it between two commands lets another process remove or orphan parts.
func TestCLIWritesHoldTheLock(t *testing.T) {
	t.Parallel()

	fake := newFakeSecurity(t)
	fake.before = func(command []string) error {
		held, err := lockDirectory(fake.lockDir, 0)
		if err == nil {
			_ = held.Close()

			t.Errorf("%s ran without the lock", command[0])
		} else if !errors.Is(err, errLockTimeout) {
			t.Errorf("lock: %v", err)
		}

		return nil
	}

	for _, size := range []int{8000, 9000, 8} {
		mustSet(t, fake.tool(), "svc", "acct", patternBytes(size))
	}

	err := fake.tool().del("svc", "acct")
	if err != nil {
		t.Fatalf("del: %v", err)
	}

	fake.before = nil

	// The tool has to inherit the lock, see TestCLIToolKeepsTheLock.
	for _, call := range fake.calls {
		if call.held == nil || call.held.Name() != fake.lockDir {
			t.Errorf("%s was started without the lock", call.args[0])
		}
	}

	// A child that a parallel test is just forking holds a copy until its exec.
	held, err := lockDirectory(fake.lockDir, 10*time.Second)
	if err != nil {
		t.Fatalf("the lock outlived the last command: %v", err)
	}

	_ = held.Close()
}

// TestCLIToolKeepsTheLock closes the caller's copy of the lock while the tool is
// running, which is what the kernel does when the caller is killed.
func TestCLIToolKeepsTheLock(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	held, err := lockDirectory(dir, 0)
	if err != nil {
		t.Fatalf("lock: %v", err)
	}

	finish := filepath.Join(dir, "finish")

	cmd := toolCommand(t.Context(), "/bin/sh", held, "", "-c", `while [ ! -e "$0" ]; do sleep 0.01; done`, finish)

	err = cmd.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	_ = held.Close()

	_, err = lockDirectory(dir, 50*time.Millisecond)
	if !errors.Is(err, errLockTimeout) {
		t.Errorf("lock while the tool runs = %v, want errLockTimeout", err)
	}

	err = os.WriteFile(finish, nil, 0o600)
	if err != nil {
		t.Fatalf("finish: %v", err)
	}

	// Waits, rather than failing at once, for a holder that is about to let go.
	next, err := lockDirectory(dir, 10*time.Second)
	if err != nil {
		t.Fatalf("lock after the tool exits: %v", err)
	}

	_ = next.Close()

	err = cmd.Wait()
	if err != nil {
		t.Errorf("tool: %v", err)
	}
}

// TestCLIWritesWhereNothingCanBeLocked: the tool can write in places where the
// lock cannot be taken, such as a sandbox or an account with no home directory.
func TestCLIWritesWhereNothingCanBeLocked(t *testing.T) {
	t.Parallel()

	unreadable := t.TempDir()

	err := os.Chmod(unreadable, 0)
	if err != nil {
		t.Fatalf("chmod: %v", err)
	}

	for _, dir := range []string{unreadable, filepath.Join(t.TempDir(), "missing")} {
		tool := newFakeSecurity(t).tool()
		tool.lockDir = dir

		mustSet(t, tool, "svc", "acct", patternBytes(8000))
		assertStored(t, tool, "svc", "acct", patternBytes(8000))

		err = tool.del("svc", "acct")
		if err != nil {
			t.Errorf("del: %v", err)
		}
	}
}

// TestCLILocksTheKeychainsDirectory pins the directory itself: a wrong one that
// cannot be opened would turn the lock off without any error.
func TestCLILocksTheKeychainsDirectory(t *testing.T) {
	current, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}

	want := filepath.Join(current.HomeDir, "Library", "Keychains")

	for _, home := range []string{"", t.TempDir()} {
		t.Setenv("HOME", home)

		held, err := securityTool{}.lock()
		if err != nil {
			t.Fatalf("lock with HOME=%q: %v", home, err)
		}

		if held == nil {
			t.Fatalf("nothing locked with HOME=%q, want %s", home, want)
		}

		if held.Name() != want {
			t.Errorf("locked %s with HOME=%q, want %s", held.Name(), home, want)
		}

		_ = held.Close()
	}
}

// TestCLIConcurrentWriters races sets and dels that share only the store and the
// lock, as separate processes do. What remains must be one whole value with no
// stray parts, or nothing.
func TestCLIConcurrentWriters(t *testing.T) {
	t.Parallel()

	fake := newFakeSecurity(t)
	mine, theirs := patternBytes(8000), patternBytes(8001)[1:]

	for range 20 {
		var group sync.WaitGroup

		for _, secret := range [][]byte{mine, theirs} {
			group.Go(func() {
				err := fake.tool().set("svc", "acct", secret)
				if err != nil {
					t.Errorf("set: %v", err)
				}
			})
		}

		group.Go(func() {
			err := fake.tool().del("svc", "acct")
			if err != nil && !errors.Is(err, errItemNotFound) {
				t.Errorf("del: %v", err)
			}
		})
		group.Wait()

		got, err := fake.tool().get("svc", "acct")
		if errors.Is(err, errItemNotFound) {
			if len(fake.items) != 0 {
				t.Fatalf("%d items left with no value", len(fake.items))
			}

			continue
		}

		if err != nil || (!bytes.Equal(got, mine) && !bytes.Equal(got, theirs)) {
			t.Fatalf("get = %d bytes, %v; want one of the two values", len(got), err)
		}

		if len(fake.items) != 4 {
			t.Fatalf("%d items for one value, want 4", len(fake.items))
		}
	}
}

// TestCLISetReportsFailedCleanup: the new value is stored, but the old secret is
// still there, which the caller has to hear about.
func TestCLISetReportsFailedCleanup(t *testing.T) {
	t.Parallel()

	fake := newFakeSecurity(t)
	next := patternBytes(9000)
	mustSet(t, fake.tool(), "svc", "acct", patternBytes(8000))

	fake.before = func(command []string) error {
		if command[0] == deleteGenericPassword {
			return errSpawnFailed
		}

		return nil
	}

	err := fake.tool().set("svc", "acct", next)
	if !errors.Is(err, errSpawnFailed) {
		t.Fatalf("set = %v, want the cleanup error", err)
	}

	assertStored(t, fake.tool(), "svc", "acct", next)
}

// TestCLIMissingPartIsNotFound keeps a value that cannot be completed from being
// returned short.
func TestCLIMissingPartIsNotFound(t *testing.T) {
	t.Parallel()

	fake := newFakeSecurity(t)
	mustSet(t, fake.tool(), "svc", "acct", patternBytes(8000))

	fake.items = slices.DeleteFunc(fake.items, func(item storedItem) bool {
		return strings.HasSuffix(item.account, ".1")
	})

	got, err := fake.tool().get("svc", "acct")
	if !errors.Is(err, errItemNotFound) {
		t.Fatalf("get = %d bytes, %v; want errItemNotFound", len(got), err)
	}
}

// TestCLISetNeverReadsTheOldValue: reading an item the native backend wrote
// raises a keychain prompt, while replacing it does not.
func TestCLISetNeverReadsTheOldValue(t *testing.T) {
	t.Parallel()

	fake := newFakeSecurity(t)
	mustSet(t, fake.tool(), "svc", "acct", patternBytes(8000))
	mustSet(t, fake.tool(), "svc", "acct", patternBytes(8))

	for _, call := range fake.calls {
		if call.args[0] == findGenericPassword && slices.Contains(call.args, "-w") {
			t.Errorf("set read a stored value: %q", call.args)
		}
	}
}
