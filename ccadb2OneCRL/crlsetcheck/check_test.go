/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

package crlsetcheck

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/mozilla/OneCRL-Tools/ccadb2OneCRL/ccadb"
	"github.com/mozilla/OneCRL-Tools/ccadb2OneCRL/crlset"
	"github.com/mozilla/OneCRL-Tools/ccadb2OneCRL/onecrl"
	"github.com/mozilla/OneCRL-Tools/ccadb2OneCRL/utils"
	"github.com/zmap/zcrypto/x509"
)

var now = time.Date(2026, time.October, 27, 0, 0, 0, 0, time.UTC)

type ca struct {
	cert *stdx509.Certificate
	// The same certificate, as parsed by zcrypto.
	zcert *x509.Certificate
	key   *ecdsa.PrivateKey
}

func newCA(t *testing.T, name string, serial int64, parent *ca, eku []stdx509.ExtKeyUsage) *ca {
	return newCAExpiring(t, name, serial, parent, eku, now.Add(time.Hour))
}

func newCAExpiring(t *testing.T, name string, serial int64, parent *ca, eku []stdx509.ExtKeyUsage, notAfter time.Time) *ca {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &stdx509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              stdx509.KeyUsageCertSign,
		ExtKeyUsage:           eku,
	}
	issuer, issuerKey := template, key
	if parent != nil {
		issuer, issuerKey = parent.cert, parent.key
	}
	der, err := stdx509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := stdx509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	zcert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &ca{cert: cert, zcert: zcert, key: key}
}

func (c *ca) spkiHash() crlset.SPKIHash {
	return sha256.Sum256(c.cert.RawSubjectPublicKeyInfo)
}

func (c *ca) serial() []byte {
	return utils.NormalizeSerial(c.cert.SerialNumber.Bytes())
}

func (c *ca) revoked(date, status string) *ccadb.Certificate {
	return &ccadb.Certificate{
		DateOfRevocation: date,
		OneCRLStatus:     status,
		PemInfo:          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})),
	}
}

func (c *ca) issuerSerialRecord() *onecrl.Record {
	serial, _ := utils.RawSerialBytes(c.cert.RawTBSCertificate)
	return &onecrl.Record{IssuerName: utils.B64Encode(c.cert.RawIssuer), SerialNumber: utils.B64Encode(serial)}
}

func (c *ca) subjectKeyHashRecord() *onecrl.Record {
	hash := c.spkiHash()
	return &onecrl.Record{Subject: utils.B64Encode(c.cert.RawSubject), PubKeyHash: utils.B64Encode(hash[:])}
}

func TestCheck(t *testing.T) {
	tls := []stdx509.ExtKeyUsage{stdx509.ExtKeyUsageServerAuth}
	root := newCA(t, "Included Root", 1, nil, nil)
	// The serial number has its high bit set, so its DER encoding has a leading zero byte.
	missing := newCA(t, "Missing From OneCRL", 0x80aa, root, tls)
	inOneCRL := newCA(t, "In OneCRL", 3, root, nil)
	inOneCRLBySubject := newCA(t, "In OneCRL By Subject", 4, root, tls)
	smime := newCA(t, "S/MIME", 5, root, []stdx509.ExtKeyUsage{stdx509.ExtKeyUsageEmailProtection})
	recent := newCA(t, "Recently Revoked", 6, root, tls)
	notApplicable := newCA(t, "Not Applicable", 7, root, tls)
	notRevoked := newCA(t, "Not Revoked In CCADB", 8, root, tls)
	unknownRoot := newCA(t, "Unknown Root", 9, nil, nil)
	// Firefox does not treat anyExtendedKeyUsage as a wildcard.
	anyEKU := newCA(t, "Any EKU", 10, root, []stdx509.ExtKeyUsage{stdx509.ExtKeyUsageAny})
	// A CA certificate issued by an intermediate rather than by a root.
	subCA := newCA(t, "Sub-CA Missing From OneCRL", 11, notRevoked, nil)
	// An issuer that can't issue TLS server certificates can't issue a CA
	// certificate that can, even if the CA certificate has no EKU extension.
	smimeIssuer := newCA(t, "S/MIME Issuer", 12, root, []stdx509.ExtKeyUsage{stdx509.ExtKeyUsageEmailProtection})
	underSMIME := newCA(t, "Under S/MIME Issuer", 13, smimeIssuer, nil)
	// Expired certificates can't be used.
	expired := newCAExpiring(t, "Expired", 14, root, tls, now.Add(-time.Hour))

	in := &Input{
		CRLSet: &crlset.CRLSet{Entries: map[crlset.SPKIHash][][]byte{
			root.spkiHash(): {
				missing.serial(), inOneCRL.serial(), inOneCRLBySubject.serial(), smime.serial(),
				recent.serial(), notApplicable.serial(), notRevoked.serial(), anyEKU.serial(), expired.serial(), {0x99},
			},
			// Revocations of certificates issued by intermediates that the
			// CCADB doesn't have are presumed to be end-entity certificates.
			notRevoked.spkiHash():  {subCA.serial(), {0x98}},
			smimeIssuer.spkiHash(): {underSMIME.serial()},
			unknownRoot.spkiHash(): {{0x97}},
		}},
		Roots:         []*x509.Certificate{root.zcert},
		Intermediates: []*x509.Certificate{notRevoked.zcert, smimeIssuer.zcert},
		Revoked: []*ccadb.Certificate{
			missing.revoked("2026 Sep 29", ""),
			inOneCRL.revoked("2026 Sep 29", "Added to OneCRL"),
			inOneCRLBySubject.revoked("2026 Sep 29", "Added to OneCRL"),
			smime.revoked("2026 Sep 29", ""),
			recent.revoked("2026 Oct 20", "Ready to Add"),
			notApplicable.revoked("2026 Sep 29", "Not Applicable"),
			anyEKU.revoked("2026 Sep 29", ""),
			subCA.revoked("2026 Sep 29", ""),
			underSMIME.revoked("2026 Sep 29", ""),
			expired.revoked("2026 Sep 29", ""),
		},
		OneCRL: []*onecrl.Record{inOneCRL.issuerSerialRecord(), inOneCRLBySubject.subjectKeyHashRecord()},
		Now:    now,
	}
	findings := Check(in)

	rootHash := root.spkiHash()
	expected := map[string]Kind{
		NotInOneCRL.key(root, missing):                                              NotInOneCRL,
		NotInOneCRL.key(root, recent):                                               NotInOneCRL,
		NotRevokedInCCADB.key(root, notRevoked):                                     NotRevokedInCCADB,
		NotInOneCRL.key(notRevoked, subCA):                                          NotInOneCRL,
		string(NotDisclosedToCCADB) + ":" + hex.EncodeToString(rootHash[:]) + ":99": NotDisclosedToCCADB,
	}
	if len(findings) != len(expected) {
		for _, f := range findings {
			t.Logf("finding: %s (%s)", f.Key(), f.Subject)
		}
		t.Fatalf("expected %d findings, got %d", len(expected), len(findings))
	}
	for _, f := range findings {
		kind, ok := expected[f.Key()]
		if !ok || kind != f.Kind {
			t.Errorf("unexpected finding %s", f.Key())
		}
		if f.Key() == NotInOneCRL.key(root, missing) && (f.Subject != "CN=Missing From OneCRL" || f.Serial != "80aa" || f.RevocationDate != "2026 Sep 29") {
			t.Errorf("unexpected details %+v", f)
		}
	}
}

func (k Kind) key(issuer, c *ca) string {
	hash := issuer.spkiHash()
	return string(k) + ":" + hex.EncodeToString(hash[:]) + ":" + hex.EncodeToString(c.serial())
}

// The CCADB has certificates that Go's crypto/x509 rejects.
func TestParseCertificateLenient(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &stdx509.Certificate{
		SerialNumber:            big.NewInt(1),
		Subject:                 pkix.Name{CommonName: "Malformed Name Constraint"},
		NotBefore:               now.Add(-time.Hour),
		NotAfter:                now.Add(time.Hour),
		IsCA:                    true,
		BasicConstraintsValid:   true,
		PermittedEmailAddresses: []string{"@suva.ch"},
	}
	der, err := stdx509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stdx509.ParseCertificate(der); err == nil {
		t.Fatal("expected crypto/x509 to reject the certificate")
	}
	record := &ccadb.Certificate{PemInfo: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	cert, err := record.ParseCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if utils.NameString(cert.RawSubject) != "CN=Malformed Name Constraint" {
		t.Errorf("unexpected subject %s", utils.NameString(cert.RawSubject))
	}
	if _, err := (&ccadb.Certificate{PemInfo: "''"}).ParseCertificate(); err != ccadb.ErrNoCertificate {
		t.Errorf("expected ErrNoCertificate, got %v", err)
	}
}

// Chrome revokes some intermediates by blocking their public key.
func TestCheckBlockedSPKIs(t *testing.T) {
	tls := []stdx509.ExtKeyUsage{stdx509.ExtKeyUsageServerAuth}
	root := newCA(t, "Included Root", 1, nil, nil)
	revoked := newCA(t, "Blocked And Revoked", 2, root, tls)
	notRevoked := newCA(t, "Blocked But Not Revoked In CCADB", 3, root, tls)
	inOneCRLByKey := newCA(t, "Blocked And In OneCRL By Key", 4, root, tls)
	inOneCRLBySerial := newCA(t, "Blocked And In OneCRL By Serial", 5, root, tls)
	expired := newCAExpiring(t, "Blocked But Expired", 6, root, tls, now.Add(-time.Hour))
	notApplicable := newCA(t, "Blocked But Not Applicable", 7, root, tls)
	// Listed by serial number as well as blocked: reported once.
	listed := newCA(t, "Blocked And Listed", 8, root, tls)
	smimeIssuer := newCA(t, "S/MIME Issuer", 9, root, []stdx509.ExtKeyUsage{stdx509.ExtKeyUsageEmailProtection})
	underSMIME := newCA(t, "Blocked Under S/MIME Issuer", 10, smimeIssuer, nil)

	blocked := []crlset.SPKIHash{{0x42}} // no certificate in the CCADB has this key
	for _, c := range []*ca{revoked, notRevoked, inOneCRLByKey, inOneCRLBySerial, expired, notApplicable, listed, underSMIME} {
		blocked = append(blocked, c.spkiHash())
	}
	in := &Input{
		CRLSet: &crlset.CRLSet{
			Entries:      map[crlset.SPKIHash][][]byte{root.spkiHash(): {listed.serial()}},
			BlockedSPKIs: blocked,
		},
		Roots:         []*x509.Certificate{root.zcert},
		Intermediates: []*x509.Certificate{notRevoked.zcert, smimeIssuer.zcert},
		Revoked: []*ccadb.Certificate{
			revoked.revoked("2026 Sep 29", ""),
			inOneCRLByKey.revoked("2026 Sep 29", "Added to OneCRL"),
			inOneCRLBySerial.revoked("2026 Sep 29", "Added to OneCRL"),
			expired.revoked("2026 Sep 29", ""),
			notApplicable.revoked("2026 Sep 29", "Not Applicable"),
			listed.revoked("2026 Sep 29", ""),
			underSMIME.revoked("2026 Sep 29", ""),
		},
		OneCRL: []*onecrl.Record{inOneCRLByKey.subjectKeyHashRecord(), inOneCRLBySerial.issuerSerialRecord()},
		Now:    now,
	}
	blockedKey := func(k Kind, c *ca) string {
		hash := c.spkiHash()
		return string(k) + ":blocked:" + hex.EncodeToString(hash[:]) + ":" + hex.EncodeToString(c.serial())
	}
	expected := map[string]Kind{
		blockedKey(NotInOneCRL, revoked):          NotInOneCRL,
		blockedKey(NotRevokedInCCADB, notRevoked): NotRevokedInCCADB,
		NotInOneCRL.key(root, listed):             NotInOneCRL,
	}
	findings := Check(in)
	if len(findings) != len(expected) {
		for _, f := range findings {
			t.Logf("finding: %s (%s)", f.Key(), f.Subject)
		}
		t.Fatalf("expected %d findings, got %d", len(expected), len(findings))
	}
	for _, f := range findings {
		if kind, ok := expected[f.Key()]; !ok || kind != f.Kind {
			t.Errorf("unexpected finding %s", f.Key())
		}
		if f.Key() == blockedKey(NotInOneCRL, revoked) && (f.Subject != "CN=Blocked And Revoked" || f.Issuer != "CN=Included Root" || f.Fingerprint == "") {
			t.Errorf("unexpected details %+v", f)
		}
	}
}
