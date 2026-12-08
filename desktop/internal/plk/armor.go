package plk

import (
	"encoding/base64"
	"errors"
	"strings"
)

// Text form of a Postlock file, for messages pasted into chats or email.
const (
	ArmorHeader = "-----BEGIN POSTLOCK MESSAGE-----"
	ArmorFooter = "-----END POSTLOCK MESSAGE-----"
	armorCols   = 64
	// MaxArmored bounds how much armored text is decoded in memory.
	MaxArmored = 64 << 20
)

// Armor encodes data as text with 64-column standard base64 lines.
func Armor(data []byte) string {
	enc := base64.StdEncoding.EncodeToString(data)
	var b strings.Builder
	b.WriteString(ArmorHeader + "\n")
	for len(enc) > armorCols {
		b.WriteString(enc[:armorCols] + "\n")
		enc = enc[armorCols:]
	}
	if enc != "" {
		b.WriteString(enc + "\n")
	}
	b.WriteString(ArmorFooter + "\n")
	return b.String()
}

// IsArmored reports whether text starts (after whitespace) with the header.
func IsArmored(text []byte) bool {
	return strings.HasPrefix(strings.TrimLeft(string(text), " \t\r\n"), ArmorHeader)
}

// Unarmor decodes armored text. It tolerates surrounding whitespace and CRLF
// line endings, but the base64 itself must be canonical.
func Unarmor(text string) ([]byte, error) {
	if len(text) > MaxArmored {
		return nil, errors.New("plk: armored text too large")
	}
	text = strings.ReplaceAll(strings.TrimSpace(text), "\r\n", "\n")
	all := strings.Split(text, "\n")
	if len(all) < 2 || strings.TrimSpace(all[0]) != ArmorHeader || strings.TrimSpace(all[len(all)-1]) != ArmorFooter {
		return nil, errors.New("plk: missing BEGIN or END line (copy the whole message)")
	}
	lines := all[1 : len(all)-1]
	for i, l := range lines {
		l = strings.TrimRight(l, " \t")
		lines[i] = l
		if len(l) > armorCols || (i < len(lines)-1 && len(l) != armorCols) {
			return nil, errors.New("plk: malformed armored text")
		}
	}
	data, err := base64.StdEncoding.Strict().DecodeString(strings.Join(lines, ""))
	if err != nil {
		return nil, errors.New("plk: malformed armored text")
	}
	return data, nil
}
