//go:build darwin

package keychain

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	// splitPrefix marks a stored value as a header rather than a secret. The
	// colon is outside the base64 alphabet, so no stored secret can look like
	// one, and a version that predates splitting fails to decode it instead of
	// returning it as a secret.
	splitPrefix = "keychain-split:v1:"

	// splitPartLen is how much base64 one part carries. The rest of
	// securityCLILineMax is room for the command and the part's own key, whose
	// length does not depend on the caller's.
	splitPartLen = 3840

	// securityCommentField precedes the item's comment in the attributes that
	// find-generic-password prints.
	securityCommentField = `"icmt"<blob>="`
)

var errPartTooLong = errors.New("keychain: darwin cli: a part of the value does not fit one line")

// splitHeader is what the item under the caller's key holds when the value is
// split: the parts are the items partKey names. Every write picks a fresh id and
// writes the header last, so replacing the header switches a reader from one
// complete value to another.
type splitHeader struct {
	id    string
	parts int
}

func (h splitHeader) String() string {
	return splitPrefix + h.id + ":" + strconv.Itoa(h.parts)
}

func parseSplitHeader(value string) (splitHeader, bool) {
	rest, ok := strings.CutPrefix(value, splitPrefix)
	if !ok {
		return splitHeader{}, false
	}

	writeID, count, _ := strings.Cut(rest, ":")

	parts, err := strconv.Atoi(count)
	if err != nil || parts < 0 {
		return splitHeader{}, false
	}

	return splitHeader{id: writeID, parts: parts}, true
}

// partService names the parts of one key. A digest keeps the name short and free
// of newlines whatever the key holds, and being per key it lets del find parts
// that no header references.
func partService(service, account string) string {
	sum := sha256.Sum256([]byte(strconv.Itoa(len(service)) + ":" + service + account))

	return "keychain-split:" + hex.EncodeToString(sum[:])
}

func partAccount(id string, index int) string {
	return id + "." + strconv.Itoa(index)
}

// setSplit stores encoded as parts and then commits them with the header.
func (s securityTool) setSplit(service, account, encoded string) error {
	next, err := s.writeParts(service, account, encoded)
	if err != nil {
		return errors.Join(err, s.deleteParts(service, account, next))
	}

	prior, err := s.storedSplit(service, account)
	if err != nil {
		return errors.Join(err, s.deleteParts(service, account, next))
	}

	// The header holds no part of the secret, and argv carries any key.
	header := next.String()

	_, err = s.runArgs(addGenericPassword, "-U", "-s", service, "-a", account, "-j", header, "-w", header)
	if err != nil {
		// A write reported as failed may have landed; its parts are then live.
		stored, readErr := s.storedSplit(service, account)
		if readErr == nil && stored.id != next.id {
			return errors.Join(err, s.deleteParts(service, account, next))
		}

		return err
	}

	return s.deleteParts(service, account, prior)
}

// writeParts returns the header for what it wrote. On an error that header
// covers every part that may exist.
func (s securityTool) writeParts(service, account, encoded string) (splitHeader, error) {
	header := splitHeader{id: rand.Text()}

	for part := range slices.Chunk([]byte(encoded), splitPartLen) {
		line, ok := upsertLine(partService(service, account), partAccount(header.id, header.parts), string(part))
		if !ok {
			return header, errPartTooLong
		}

		header.parts++

		_, err := s.runLine(addGenericPassword, line)
		if err != nil {
			return header, err
		}
	}

	return header, nil
}

func (s securityTool) readParts(service, account string, header splitHeader) (string, error) {
	var encoded strings.Builder

	for i := range header.parts {
		part, err := s.findValue(partService(service, account), partAccount(header.id, i))
		if err != nil {
			return "", err
		}

		encoded.WriteString(part)
	}

	return encoded.String(), nil
}

// storedSplit reports the header of the stored value, or a zero one when it is
// absent or not split. It reads the copy in the item's comment: reading the value
// of an item the native backend wrote raises a keychain prompt, and replacing
// such an item must stay silent. A whole value written over a split one leaves
// the comment behind, which only makes the next cleanup find nothing.
func (s securityTool) storedSplit(service, account string) (splitHeader, error) {
	stdout, err := s.runArgs(findGenericPassword, "-s", service, "-a", account)
	if err != nil {
		if isSecurityNotFound(err) {
			return splitHeader{}, nil
		}

		return splitHeader{}, err
	}

	for line := range strings.Lines(string(stdout)) {
		comment, ok := strings.CutPrefix(strings.TrimSpace(line), securityCommentField)
		if ok {
			header, _ := parseSplitHeader(strings.TrimSuffix(comment, `"`))

			return header, nil
		}
	}

	return splitHeader{}, nil
}

func (s securityTool) deleteParts(service, account string, header splitHeader) error {
	for i := range header.parts {
		_, err := s.runArgs(deleteGenericPassword,
			"-s", partService(service, account), "-a", partAccount(header.id, i))
		if err != nil && !isSecurityNotFound(err) {
			return fmt.Errorf("remove unused parts: %w", err)
		}
	}

	return nil
}

// deleteAllParts removes every part stored for the key, including those an
// interrupted set left without a header. Without an account the tool deletes one
// match per run.
func (s securityTool) deleteAllParts(service, account string) error {
	for {
		_, err := s.runArgs(deleteGenericPassword, "-s", partService(service, account))
		if isSecurityNotFound(err) {
			return nil
		}

		if err != nil {
			return err
		}
	}
}
