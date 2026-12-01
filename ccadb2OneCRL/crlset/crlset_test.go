/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

package crlset

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"
)

func encode(header string, entries map[SPKIHash][][]byte) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, uint16(len(header)))
	b.WriteString(header)
	for issuerSPKIHash, serials := range entries {
		b.Write(issuerSPKIHash[:])
		binary.Write(&b, binary.LittleEndian, uint32(len(serials)))
		for _, serial := range serials {
			b.WriteByte(byte(len(serial)))
			b.Write(serial)
		}
	}
	return b.Bytes()
}

const header = `{"Version":0,"ContentType":"CRLSet","Sequence":42,"NumParents":1}`

func TestParse(t *testing.T) {
	issuerSPKIHash := SPKIHash{1, 2, 3}
	set, err := Parse(encode(header, map[SPKIHash][][]byte{
		issuerSPKIHash: {{0x01, 0x02}, {0x00, 0x80, 0x01}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if set.Header.Sequence != 42 {
		t.Errorf("expected sequence 42, got %d", set.Header.Sequence)
	}
	serials := set.Entries[issuerSPKIHash]
	if len(serials) != 2 || !bytes.Equal(serials[0], []byte{0x01, 0x02}) || !bytes.Equal(serials[1], []byte{0x80, 0x01}) {
		t.Errorf("unexpected serials %x", serials)
	}
}

func TestParseTruncated(t *testing.T) {
	b := encode(header, map[SPKIHash][][]byte{{1}: {{0x01, 0x02}}})
	for i := 0; i < len(b); i++ {
		if _, err := Parse(b[:i]); err == nil && i != 2+len(header) {
			t.Errorf("expected an error when truncated to %d bytes", i)
		}
	}
}

func TestParseWrongContentType(t *testing.T) {
	if _, err := Parse(encode(`{"ContentType":"Other"}`, nil)); err == nil {
		t.Error("expected an error")
	}
}

func TestFromCRX3(t *testing.T) {
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	w, _ := zw.Create("manifest.json")
	w.Write([]byte("{}"))
	w, _ = zw.Create("crl-set")
	w.Write(encode(header, map[SPKIHash][][]byte{{1}: {{0x01}}}))
	zw.Close()

	protobufHeader := []byte("not really a protobuf")
	var crx bytes.Buffer
	crx.WriteString("Cr24")
	binary.Write(&crx, binary.LittleEndian, uint32(3))
	binary.Write(&crx, binary.LittleEndian, uint32(len(protobufHeader)))
	crx.Write(protobufHeader)
	crx.Write(archive.Bytes())

	set, err := FromCRX3(crx.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if set.Header.Sequence != 42 || len(set.Entries) != 1 {
		t.Errorf("unexpected CRLSet %+v", set)
	}
	if _, err := FromCRX3(archive.Bytes()); err == nil {
		t.Error("expected an error for a bare zip archive")
	}
}

func TestParseHeader(t *testing.T) {
	for _, tc := range []struct {
		header string
		ok     bool
	}{
		{`{"Version":0,"ContentType":"CRLSet","Sequence":1}`, true},
		{`{"Version":0,"ContentType":"CRLSet","Sequence":1,"NotAfter":0}`, true},
		{`{"Version":0,"ContentType":"CRLSet","Sequence":1,"NotAfter":1798761600}`, true},
		{`{"Version":0,"ContentType":"CRLSet","Sequence":1,"NotAfter":-1}`, false},
		{`{"Version":1,"ContentType":"CRLSet","Sequence":1}`, false},
		{`{"ContentType":"CRLSet","Sequence":1}`, false},
		{`{"Version":0,"ContentType":"CRLSet"}`, false},
		{`{"Version":0,"ContentType":"Other","Sequence":1}`, false},
		{`{"Version":0,"ContentType":"CRLSet","Sequence":1,"BlockedSPKIs":["JdoaFYu/z7InwnI7GFfUwY57qnQXtPnv+TZrXoafizk="]}`, true},
		{`{"Version":0,"ContentType":"CRLSet","Sequence":1,"BlockedSPKIs":["not base64"]}`, false},
		{`{"Version":0,"ContentType":"CRLSet","Sequence":1,"BlockedSPKIs":["AAEC"]}`, false},
		{`not json`, false},
	} {
		_, err := Parse(encode(tc.header, nil))
		if (err == nil) != tc.ok {
			t.Errorf("Parse with header %s: got error %v, want ok=%v", tc.header, err, tc.ok)
		}
	}
}

// A real CRLSet, so that the tests don't only check the parser against the
// test's own understanding of the format. This is the CRLSet that Omaha sent
// to the "Auto androidlowmem" cohort on 2026-11-30, which is much smaller than
// the full one. The expected values were computed with an independent parser.
func TestRealCRLSet(t *testing.T) {
	crx, err := os.ReadFile("testdata/crlset-10947-androidlowmem.crx3")
	if err != nil {
		t.Fatal(err)
	}
	if hash := sha256.Sum256(crx); hex.EncodeToString(hash[:]) != "46e740ddebe086e39565d4cb732920421f7820fc61d5f53ec7ead66a9835f758" {
		t.Fatal("testdata/crlset-10947-androidlowmem.crx3 has changed")
	}
	set, err := FromCRX3(crx)
	if err != nil {
		t.Fatal(err)
	}
	if set.Header.Sequence != 10947 || set.Header.NumParents != 208 {
		t.Errorf("unexpected header %+v", set.Header)
	}
	if len(set.Entries) != 208 || set.Count() != 1090 {
		t.Errorf("expected 208 issuers and 1090 serials, got %d and %d", len(set.Entries), set.Count())
	}
	var issuerSPKIHash SPKIHash
	hex.Decode(issuerSPKIHash[:], []byte("3380709af3b096be3cc2a40548142c0a520028db09e2cb77ae2206616ab6cbb4"))
	serials := set.Entries[issuerSPKIHash]
	if len(serials) != 55 || hex.EncodeToString(serials[0]) != "22b9b107e40eae9dcf" {
		t.Errorf("unexpected serials for %x: %d, first %x", issuerSPKIHash, len(serials), serials[0])
	}
	if len(set.BlockedSPKIs) != 177 || hex.EncodeToString(set.BlockedSPKIs[0][:]) != "25da1ad58bbfcfb227d8723b1857d4c18e7baa7417b4f9eff9366b5e869f8b39" {
		t.Errorf("unexpected blocked SPKIs: %d", len(set.BlockedSPKIs))
	}
}
