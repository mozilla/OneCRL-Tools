/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Package crlset fetches and parses Chrome's CRLSet.
//
// A CRLSet is a list of revoked serial numbers keyed by the SHA-256 hash of
// the issuer's SubjectPublicKeyInfo. Chrome distributes it as a component
// through the Omaha update protocol. The component is a CRX3 file which
// wraps a zip archive which contains a file named "crl-set".
//
// The "crl-set" file is formatted as follows:
//
//	uint16 header_length (little endian)
//	byte   header[header_length] (JSON)
//	repeated {
//	    byte   issuer_spki_sha256[32]
//	    uint32 num_serials (little endian)
//	    repeated num_serials times {
//	        uint8 serial_length
//	        byte  serial[serial_length]
//	    }
//	}
//
// Serial numbers in a CRLSet do not have the leading zero byte that
// DER requires when the high bit of the first byte is set.
package crlset

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/pkg/errors"

	"github.com/mozilla/OneCRL-Tools/ccadb2OneCRL/utils"
)

// AppID is the Omaha application ID of the CRLSet component.
const AppID = "hfnkpimlhhgieaddgfemjhofmfblmnib"

// Omaha assigns clients to cohorts, and some cohorts (e.g. "Auto androidlowmem",
// which is the default for a request like this one) receive a heavily
// truncated CRLSet. The "force_full" tag puts us in the "Auto full" cohort,
// which is what desktop Chrome installations receive. This is the request
// that github.com/agl/crlset-tools makes.
var updateURL = (&url.URL{
	Scheme: "https",
	Host:   "clients2.google.com",
	Path:   "/service/update2/crx",
	RawQuery: url.Values{
		"x":   {"id=" + AppID + "&v=&uc&acceptformat=crx3"},
		"tag": {"force_full"},
	}.Encode(),
}).String()

// SPKIHash is the SHA-256 hash of a SubjectPublicKeyInfo.
type SPKIHash [sha256.Size]byte

type Header struct {
	Version     int
	ContentType string
	Sequence    int
	NumParents  int
}

type CRLSet struct {
	Header Header
	// Revoked serial numbers (without leading zero bytes) keyed by the
	// SHA-256 hash of the issuer's SubjectPublicKeyInfo.
	Entries map[SPKIHash][][]byte
	// Hashes of public keys that Chrome rejects in any certificate. Chrome
	// revokes some intermediates this way rather than by serial number.
	BlockedSPKIs []SPKIHash
}

// Parse parses the contents of a "crl-set" file.
func Parse(b []byte) (*CRLSet, error) {
	if len(b) < 2 {
		return nil, errors.New("crlset: truncated header length")
	}
	headerLen := int(binary.LittleEndian.Uint16(b))
	b = b[2:]
	if len(b) < headerLen {
		return nil, errors.New("crlset: truncated header")
	}
	set := &CRLSet{Entries: make(map[SPKIHash][][]byte)}
	if err := parseHeader(b[:headerLen], set); err != nil {
		return nil, err
	}
	b = b[headerLen:]
	const entryHeaderLen = sha256.Size + 4
	for len(b) > 0 {
		if len(b) < entryHeaderLen {
			return nil, errors.New("crlset: truncated entry")
		}
		issuerSPKIHash := SPKIHash(b[:sha256.Size])
		numSerials := binary.LittleEndian.Uint32(b[sha256.Size:entryHeaderLen])
		b = b[entryHeaderLen:]
		serials := make([][]byte, 0, numSerials)
		for i := uint32(0); i < numSerials; i++ {
			if len(b) < 1 {
				return nil, errors.New("crlset: truncated serial")
			}
			length := int(b[0])
			b = b[1:]
			if len(b) < length {
				return nil, errors.New("crlset: truncated serial")
			}
			serials = append(serials, utils.NormalizeSerial(b[:length]))
			b = b[length:]
		}
		set.Entries[issuerSPKIHash] = append(set.Entries[issuerSPKIHash], serials...)
	}
	return set, nil
}

// parseHeader parses and validates the header in the same way that Chromium
// does (see CRLSet::Parse in net/cert/crl_set.cc).
func parseHeader(b []byte, set *CRLSet) error {
	header := &set.Header
	if err := json.Unmarshal(b, header); err != nil {
		return errors.Wrap(err, "crlset: malformed header")
	}
	// Distinguish missing fields from zero values.
	var present struct {
		Version      *int
		Sequence     *int
		NotAfter     *float64
		BlockedSPKIs []string
	}
	if err := json.Unmarshal(b, &present); err != nil {
		return errors.Wrap(err, "crlset: malformed header")
	}
	if header.ContentType != "CRLSet" {
		return fmt.Errorf("crlset: unexpected content type %q", header.ContentType)
	}
	if present.Version == nil || *present.Version != 0 {
		return errors.New("crlset: unsupported version")
	}
	if present.Sequence == nil {
		return errors.New("crlset: missing sequence number")
	}
	if present.NotAfter != nil && *present.NotAfter < 0 {
		return errors.New("crlset: negative NotAfter")
	}
	for _, encoded := range present.BlockedSPKIs {
		hash, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(hash) != sha256.Size {
			return fmt.Errorf("crlset: malformed blocked SPKI hash %q", encoded)
		}
		set.BlockedSPKIs = append(set.BlockedSPKIs, SPKIHash(hash))
	}
	return nil
}

// Count returns the number of revoked serial numbers in the CRLSet.
func (s *CRLSet) Count() int {
	n := 0
	for _, serials := range s.Entries {
		n += len(serials)
	}
	return n
}

type updateResponse struct {
	XMLName xml.Name `xml:"gupdate"`
	Apps    []struct {
		AppID       string `xml:"appid,attr"`
		Status      string `xml:"status,attr"`
		CohortName  string `xml:"cohortname,attr"`
		UpdateCheck struct {
			Status     string `xml:"status,attr"`
			Codebase   string `xml:"codebase,attr"`
			HashSHA256 string `xml:"hash_sha256,attr"`
		} `xml:"updatecheck"`
	} `xml:"app"`
}

// Fetch downloads the current CRLSet from Google's update servers.
//
// The integrity of the download is checked against the SHA-256 hash in the
// (HTTPS) Omaha response. The CRX3 signature is not verified.
func Fetch(client *http.Client) (*CRLSet, error) {
	resp, err := client.Get(updateURL)
	if err != nil {
		return nil, errors.Wrap(err, "crlset: omaha request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crlset: omaha returned status %d", resp.StatusCode)
	}
	var update updateResponse
	if err := xml.NewDecoder(resp.Body).Decode(&update); err != nil {
		return nil, errors.Wrap(err, "crlset: malformed omaha response")
	}
	if len(update.Apps) != 1 || update.Apps[0].AppID != AppID {
		return nil, errors.New("crlset: omaha response does not describe the CRLSet component")
	}
	app := update.Apps[0]
	if app.Status != "ok" || app.UpdateCheck.Status != "ok" {
		return nil, fmt.Errorf("crlset: omaha update check failed: %s/%s", app.Status, app.UpdateCheck.Status)
	}
	if strings.Contains(strings.ToLower(app.CohortName), "lowmem") {
		return nil, fmt.Errorf("crlset: omaha assigned us to the truncated %q cohort", app.CohortName)
	}
	expectedHash, err := hex.DecodeString(app.UpdateCheck.HashSHA256)
	if err != nil || len(expectedHash) != sha256.Size {
		return nil, errors.New("crlset: malformed package hash")
	}
	// Omaha gives an http:// download URL. The hash check makes https://
	// unnecessary for integrity, but there is no reason not to use it.
	download, err := url.Parse(app.UpdateCheck.Codebase)
	if err != nil || (download.Scheme != "http" && download.Scheme != "https") {
		return nil, fmt.Errorf("crlset: malformed download URL %q", app.UpdateCheck.Codebase)
	}
	download.Scheme = "https"
	crxResp, err := client.Get(download.String())
	if err != nil {
		return nil, errors.Wrap(err, "crlset: download failed")
	}
	defer crxResp.Body.Close()
	crx, err := io.ReadAll(crxResp.Body)
	if err != nil {
		return nil, err
	}
	if crxResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crlset: download returned status %d", crxResp.StatusCode)
	}
	if hash := sha256.Sum256(crx); !bytes.Equal(hash[:], expectedHash) {
		return nil, errors.New("crlset: downloaded package does not match the hash in the omaha response")
	}
	return FromCRX3(crx)
}

// FromCRX3 extracts and parses the "crl-set" file from a CRX3 package.
func FromCRX3(crx []byte) (*CRLSet, error) {
	archive, err := unwrapCRX3(crx)
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, errors.Wrap(err, "crlset: malformed zip archive")
	}
	for _, f := range zr.File {
		if f.Name != "crl-set" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		if err != nil {
			return nil, err
		}
		return Parse(b)
	}
	return nil, errors.New("crlset: no crl-set file in package")
}

// A CRX3 file is the magic "Cr24", a uint32 version (3), a uint32 header
// length, a protobuf header of that length, and then a zip archive.
func unwrapCRX3(crx []byte) ([]byte, error) {
	if len(crx) < 12 || string(crx[:4]) != "Cr24" {
		return nil, errors.New("crlset: not a CRX file")
	}
	if version := binary.LittleEndian.Uint32(crx[4:8]); version != 3 {
		return nil, fmt.Errorf("crlset: unsupported CRX version %d", version)
	}
	headerLen := binary.LittleEndian.Uint32(crx[8:12])
	if uint64(len(crx)) < 12+uint64(headerLen) {
		return nil, errors.New("crlset: truncated CRX header")
	}
	return crx[12+headerLen:], nil
}
