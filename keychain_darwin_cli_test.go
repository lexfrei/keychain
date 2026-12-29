//go:build darwin

package keychain

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// errSpawnFailed stands in for the error a failing security(1) run returns. Its
// message is not what the tests assert; the wrapping around it is.
var errSpawnFailed = errors.New("exit status 45")

// spawnCall is one /usr/bin/security invocation as the OS would have seen it.
type spawnCall struct {
	stdin string
	args  []string
	held  *os.File
}

// fakeSpawn stands in for the process seam so these tests assert what would be
// spawned — argv and standard input — without touching a real keychain.
type fakeSpawn struct {
	calls  []spawnCall
	stdout []byte
	stderr []byte
	err    error
}

func (f *fakeSpawn) spawn(_ *os.File, stdin string, args ...string) ([]byte, []byte, error) {
	f.calls = append(f.calls, spawnCall{stdin: stdin, args: args})

	return f.stdout, f.stderr, f.err
}

// onlyWrite returns the one invocation that fed the tool a command line.
func (f *fakeSpawn) onlyWrite(t *testing.T) spawnCall {
	t.Helper()

	writes := slices.DeleteFunc(slices.Clone(f.calls), func(call spawnCall) bool { return call.stdin == "" })
	if len(writes) != 1 {
		t.Fatalf("commands on stdin = %d, want exactly 1", len(writes))
	}

	return writes[0]
}

// TestQuoteSecurityArg pins the quoting that `security -i` actually accepts. Its
// parser is not a shell: a quote is honoured only at a token's start, the
// matching quote ends the token, and a backslash means "take the next byte
// literally" everywhere — inside single quotes too. That last rule is why
// go-keyring's single-quote escaping cannot be reused here: it turns a service
// name containing a backslash into a different name (silently, exit 0) and makes
// one containing a quote a usage error. Every case below round-trips through
// /usr/bin/security on macOS 27.0.
func TestQuoteSecurityArg(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "svc", `"svc"`},
		{"space", "my svc", `"my svc"`},
		{"double quote", `sv"c`, `"sv\"c"`},
		{"single quote", "sv'c", `"sv'c"`},
		{"both quotes", `sv'c"d`, `"sv'c\"d"`},
		{"backslash", `sv\c`, `"sv\\c"`},
		{"trailing backslash", `svc\`, `"svc\\"`},
		{"dollar", "sv$c", `"sv\$c"`},
		{"backtick", "sv`c", "\"sv\\`c\""},
		{"tab", "sv\tc", "\"sv\tc\""},
		{"carriage return", "sv\rc", "\"sv\rc\""},
		{"empty", "", `""`},
		{"utf8", "пароль", `"пароль"`},
		{"base64 padding", "aGVsbG8=", `"aGVsbG8="`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := quoteSecurityArg(tt.in)
			if got != tt.want {
				t.Errorf("quoteSecurityArg(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestCLISetKeepsTheSecretOffArgv is the point of the stdin transport: a value in
// argv is readable by any process of the same user for the duration of the call
// (ps) and is kept by anything that records process arguments. The tool must see
// exactly `-i`, with the command line — and the value — on its standard input.
func TestCLISetKeepsTheSecretOffArgv(t *testing.T) {
	t.Parallel()

	secret := []byte("s3cr3t\x00with-NUL")
	encoded := base64.StdEncoding.EncodeToString(secret)
	spy := &fakeSpawn{}

	err := securityTool{spawn: spy.spawn, lockDir: t.TempDir()}.set("svc", "acct", secret)
	if err != nil {
		t.Fatalf("set: %v", err)
	}

	call := spy.onlyWrite(t)

	if len(call.args) != 1 || call.args[0] != securityInteractive {
		t.Fatalf("argv = %q, want [%q]", call.args, securityInteractive)
	}

	for _, arg := range call.args {
		if strings.Contains(arg, encoded) || strings.Contains(arg, string(secret)) {
			t.Errorf("argv element %q carries the secret", arg)
		}
	}

	want := `add-generic-password -U -s "svc" -a "acct" -w "` + encoded + `"`
	if call.stdin != want {
		t.Errorf("stdin = %q, want %q", call.stdin, want)
	}
}

// TestCLISetQuotesTheKeyOnStdin covers the keys the line has to survive: the
// service and account are caller data and may hold whitespace or a quote, which
// the tool's splitter would otherwise read as another argument.
func TestCLISetQuotesTheKeyOnStdin(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		service string
		account string
		want    string
	}{
		{
			name:    "space in both",
			service: "my service",
			account: "my account",
			want:    `add-generic-password -U -s "my service" -a "my account" -w "dg=="`,
		},
		{
			name:    "double quote in both",
			service: `sv"c`,
			account: `ac"ct`,
			want:    `add-generic-password -U -s "sv\"c" -a "ac\"ct" -w "dg=="`,
		},
		{
			name:    "space and double quote",
			service: `my "quoted" service`,
			account: `my "quoted" account`,
			want:    `add-generic-password -U -s "my \"quoted\" service" -a "my \"quoted\" account" -w "dg=="`,
		},
		{
			name:    "single quote and backslash",
			service: `sv'c\d`,
			account: `ac'ct\d`,
			want:    `add-generic-password -U -s "sv'c\\d" -a "ac'ct\\d" -w "dg=="`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			spy := &fakeSpawn{}

			err := securityTool{spawn: spy.spawn, lockDir: t.TempDir()}.set(tt.service, tt.account, []byte("v"))
			if err != nil {
				t.Fatalf("set: %v", err)
			}

			call := spy.onlyWrite(t)
			if call.stdin != tt.want {
				t.Errorf("stdin = %q, want %q", call.stdin, tt.want)
			}
		})
	}
}

// TestCLISetTransportBoundary pins where a value stops fitting on one line. Past
// securityCLILineMax the tool's read cuts the command, so the value loses its
// tail and the remainder is parsed as another command: fed the 16 KB contract
// payload it stored a 4008-byte prefix of the 21848 base64 bytes and created
// the item regardless (measured with a 43-byte service name; how much survives
// depends on how much of the line the key spends). What the cap itself is worth
// is measured against the tool in TestDarwinCLIReadsAtMost4095Bytes, not
// asserted here.
func TestCLISetTransportBoundary(t *testing.T) {
	t.Parallel()

	const service, account = "svc", "acct"

	// Ask the renderer where the boundary falls rather than restating its
	// arithmetic here: what has to fit is the whole line, and how much of it the
	// key spends is the renderer's business.
	fits := largestStdinSecret(t, service, account)

	tests := []struct {
		name      string
		size      int
		wantItems int
	}{
		{"largest value that fits on one line", fits, 1},
		{"one byte past the line buffer", fits + 1, 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeSecurity(t)
			mustSet(t, fake.tool(), service, account, patternBytes(tt.size))

			if len(fake.items) != tt.wantItems {
				t.Errorf("stored as %d items, want %d", len(fake.items), tt.wantItems)
			}
		})
	}
}

// TestCLISetFailsForAKeyHoldingNUL pins that a NUL in the key, which neither
// transport can carry, fails before any process starts, so nothing is written.
func TestCLISetFailsForAKeyHoldingNUL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		service string
		account string
	}{
		{"NUL in service", "sv\x00c", "acct"},
		{"NUL in account", "svc", "ac\x00ct"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			spy := &fakeSpawn{}

			err := securityTool{spawn: spy.spawn, lockDir: t.TempDir()}.set(tt.service, tt.account, []byte("v"))
			if err == nil {
				t.Fatal("set with a NUL in the key returned nil")
			}

			if !strings.Contains(err.Error(), "add-generic-password") {
				t.Errorf("error %q does not name the subcommand", err)
			}

			if !errors.Is(err, syscall.EINVAL) {
				t.Errorf("error %v is not EINVAL", err)
			}

			if len(spy.calls) != 0 {
				t.Errorf("security ran %d times, want 0", len(spy.calls))
			}
		})
	}
}

// TestCLIGetRejectsAValueItDidNotWrite covers the decode path a caller reaches
// after the mistake the docs warn about: an item written straight through
// `security add-generic-password`, or by the native backend, holds something
// that is not the base64 this path stores. That has to be an error, and not the
// absent-item error either, or a caller retries a write over a value that is
// really there.
func TestCLIGetRejectsAValueItDidNotWrite(t *testing.T) {
	t.Parallel()

	spy := &fakeSpawn{stdout: []byte("this is not base64\n")}

	got, err := securityTool{spawn: spy.spawn}.get("svc", "acct")
	if err == nil {
		t.Fatalf("get returned %q and no error for a value it did not write", got)
	}

	if errors.Is(err, errItemNotFound) {
		t.Errorf("a value that will not decode must not read as absent: %v", err)
	}

	if !strings.Contains(err.Error(), "decode") {
		t.Errorf("error %q does not say the value failed to decode", err)
	}
}

// TestCLIGetAndDeleteStayOnArgv pins that only the write uses standard input.
// find-generic-password prints a value and receives none; delete-generic-password
// carries none. Neither has a secret to hide, and argv keeps them one-shot, so
// the exit-status mapping below is the tool's own.
func TestCLIGetAndDeleteStayOnArgv(t *testing.T) {
	t.Parallel()

	fake := newFakeSecurity(t)
	fake.items = []storedItem{{service: "svc", account: "acct", value: "dg=="}}

	assertStored(t, fake.tool(), "svc", "acct", []byte("v"))

	err := fake.tool().del("svc", "acct")
	if err != nil {
		t.Fatalf("del: %v", err)
	}

	for _, call := range fake.calls {
		if call.stdin != "" || call.args[0] == securityInteractive {
			t.Errorf("spawned %q with stdin %q, want the argv form", call.args, call.stdin)
		}
	}
}

// TestCLIErrorNamesTheSubcommand keeps the diagnostics identical across the two
// transports. The stdin form's argv is just `-i`, so the subcommand in the
// message has to come from the line the tool was fed, and the tool's stderr must
// still reach the caller.
func TestCLIErrorNamesTheSubcommand(t *testing.T) {
	t.Parallel()

	spy := &fakeSpawn{
		stderr: []byte("security: SecKeychainItemCreateFromContent: some failure\n"),
		err:    errSpawnFailed,
	}

	_, err := securityTool{spawn: spy.spawn}.runLine(addGenericPassword, "line")
	if err == nil {
		t.Fatal("runLine returned nil for a failing security invocation")
	}

	if !strings.Contains(err.Error(), "add-generic-password") {
		t.Errorf("error %q does not name the subcommand", err)
	}

	if !strings.Contains(err.Error(), "some failure") {
		t.Errorf("error %q drops the tool's stderr", err)
	}
}

// TestCLINotFoundClassification pins the absent-item mapping the public Get and
// Delete depend on: security(1) reports errSecItemNotFound (-25300) as exit 44,
// and this maps it to errItemNotFound. It drives a fake spawn, so it covers the
// classification and nothing about the tool; that the interactive mode really
// does return a failing subcommand's own status is a claim about the tool and is
// pinned against it by TestDarwinCLIPropagatesSubcommandStatus.
func TestCLINotFoundClassification(t *testing.T) {
	t.Parallel()

	notFound := exitStatus(t, securityCLINotFound)

	_, err := securityTool{spawn: (&fakeSpawn{err: notFound}).spawn}.get("svc", "acct")
	if !errors.Is(err, errItemNotFound) {
		t.Errorf("get on exit 44 = %v, want errItemNotFound", err)
	}

	err = securityTool{spawn: (&fakeSpawn{err: notFound}).spawn, lockDir: t.TempDir()}.del("svc", "acct")
	if !errors.Is(err, errItemNotFound) {
		t.Errorf("del on exit 44 = %v, want errItemNotFound", err)
	}

	other := exitStatus(t, 1)

	_, err = securityTool{spawn: (&fakeSpawn{err: other}).spawn}.get("svc", "acct")
	if errors.Is(err, errItemNotFound) {
		t.Errorf("get on exit 1 = %v, want a plain error, not errItemNotFound", err)
	}
}

// largestStdinSecret returns the largest secret, in bytes, whose upsert line
// still fits the interactive mode for this key. It asks the production renderer
// instead of repeating its arithmetic, so the boundary under test is the one the
// backend actually applies.
func largestStdinSecret(t *testing.T, service, account string) int {
	t.Helper()

	for size := securityCLILineMax; size > 0; size-- {
		_, ok := upsertLine(service, account, base64.StdEncoding.EncodeToString(patternBytes(size)))
		if ok {
			return size
		}
	}

	t.Fatalf("no secret size fits one line for service %q", service)

	return 0
}

// exitStatus returns the error of a process that exited with code, so the
// exit-status mapping can be tested without a keychain or a real security run.
func exitStatus(t *testing.T, code int) error {
	t.Helper()

	err := exec.CommandContext(t.Context(), "/bin/sh", "-c", "exit "+strconv.Itoa(code)).Run()

	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != code {
		t.Fatalf("helper process did not exit %d: %v", code, err)
	}

	return fmt.Errorf("helper process: %w", err)
}
