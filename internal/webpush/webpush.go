// Package webpush sends Web Push messages (phone notifications) the way
// browsers take them: the payload encrypted for one subscription (RFC
// 8291, aes128gcm) and the request signed with the server's VAPID key
// (RFC 8292). Only the standard library is used.
package webpush

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// b64 is unpadded base64url, the encoding Web Push uses for keys.
var b64 = base64.RawURLEncoding

// DecodeKey reads base64url with or without padding (browsers differ).
func DecodeKey(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	if b, err := b64.DecodeString(s); err == nil {
		return b, nil
	}
	// Some clients send standard base64.
	return base64.RawStdEncoding.DecodeString(s)
}

// EncodeKey writes base64url without padding.
func EncodeKey(b []byte) string { return b64.EncodeToString(b) }

// headerLen is the aes128gcm header: salt (16), record size (4), key id
// length (1) and the sender's public key (65).
const headerLen = 16 + 4 + 1 + 65

// recordSize is the rs field: one record of at most 4096 bytes.
const recordSize = 4096

// MaxPlain is the most plaintext one message carries: 4096 bytes after
// encryption, less the header, the padding delimiter and the GCM tag.
const MaxPlain = recordSize - headerLen - 1 - 16

// Subscription is what a browser's PushSubscription gives: where to send
// and its two keys.
type Subscription struct {
	Endpoint string
	P256dh   []byte // the browser's public key, uncompressed P-256 (65 bytes)
	Auth     []byte // the auth secret (16 bytes)
}

// CheckKeys reports what is wrong with a subscription's keys, if anything.
func CheckKeys(p256dh, auth []byte) error {
	if len(auth) != 16 {
		return errors.New("auth must be 16 bytes")
	}
	if len(p256dh) != 65 || p256dh[0] != 4 {
		return errors.New("p256dh must be an uncompressed P-256 key")
	}
	if _, err := ecdh.P256().NewPublicKey(p256dh); err != nil {
		return errors.New("p256dh is not a P-256 key")
	}
	return nil
}

// Encrypt encrypts plaintext for the browser with public key uaPublic and
// auth secret auth (RFC 8291), in one aes128gcm record.
func Encrypt(plaintext, uaPublic, auth []byte) ([]byte, error) {
	as, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return encrypt(plaintext, uaPublic, auth, as, salt)
}

// encrypt is Encrypt with the sender key and salt given (the RFC's test
// vector fixes both).
func encrypt(plaintext, uaPublic, auth []byte, as *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	if len(plaintext) > MaxPlain {
		return nil, fmt.Errorf("payload is %d bytes, at most %d fit", len(plaintext), MaxPlain)
	}
	if err := CheckKeys(uaPublic, auth); err != nil {
		return nil, err
	}
	ua, _ := ecdh.P256().NewPublicKey(uaPublic)
	secret, err := as.ECDH(ua)
	if err != nil {
		return nil, err
	}
	asPublic := as.PublicKey().Bytes()
	cek, nonce, err := contentKeys(secret, auth, salt, uaPublic, asPublic)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(cek)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, headerLen+len(plaintext)+1+gcm.Overhead())
	out = append(out, salt...)
	out = binary.BigEndian.AppendUint32(out, recordSize)
	out = append(out, byte(len(asPublic)))
	out = append(out, asPublic...)
	record := append(append(make([]byte, 0, len(plaintext)+1), plaintext...), 2) // 0x02: the last record, no padding
	return gcm.Seal(out, nonce, record, nil), nil
}

// contentKeys derives the content key and nonce (RFC 8291 section 3.4).
func contentKeys(secret, auth, salt, uaPublic, asPublic []byte) (cek, nonce []byte, err error) {
	info := "WebPush: info\x00" + string(uaPublic) + string(asPublic)
	ikm, err := hkdf.Key(sha256.New, secret, auth, info, 32)
	if err != nil {
		return nil, nil, err
	}
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, nil, err
	}
	if cek, err = hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16); err != nil {
		return nil, nil, err
	}
	nonce, err = hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	return cek, nonce, err
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Decrypt reverses Encrypt with the browser's private key and auth
// secret: what a browser does with a push. The server never needs it;
// tests (and a test push endpoint) do.
func Decrypt(body []byte, ua *ecdh.PrivateKey, auth []byte) ([]byte, error) {
	if len(body) < 21 {
		return nil, errors.New("too short for an aes128gcm header")
	}
	salt, idLen := body[:16], int(body[20])
	if len(body) < 21+idLen {
		return nil, errors.New("too short for its key id")
	}
	asPublic := body[21 : 21+idLen]
	as, err := ecdh.P256().NewPublicKey(asPublic)
	if err != nil {
		return nil, fmt.Errorf("sender key: %w", err)
	}
	secret, err := ua.ECDH(as)
	if err != nil {
		return nil, err
	}
	cek, nonce, err := contentKeys(secret, auth, salt, ua.PublicKey().Bytes(), asPublic)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(cek)
	if err != nil {
		return nil, err
	}
	record, err := gcm.Open(nil, nonce, body[21+idLen:], nil)
	if err != nil {
		return nil, err
	}
	// Padding is zeros after the delimiter: 0x02 ends the last record.
	i := len(record) - 1
	for i >= 0 && record[i] == 0 {
		i--
	}
	if i < 0 || record[i] != 2 {
		return nil, errors.New("no last-record delimiter")
	}
	return record[:i], nil
}

// ---- VAPID (RFC 8292) ----

// VAPID is the server's signing key: push services check that pushes to
// a subscription come from the server whose public key the browser was
// given (ISUPPORT VAPID).
type VAPID struct {
	priv   *ecdsa.PrivateKey
	public string // base64url of the uncompressed public key
}

// NewVAPID makes a new key.
func NewVAPID() (*VAPID, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return vapidOf(k)
}

// ParseVAPID reads a key written by Private.
func ParseVAPID(private string) (*VAPID, error) {
	b, err := DecodeKey(private)
	if err != nil {
		return nil, err
	}
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), b)
	if err != nil {
		return nil, err
	}
	return vapidOf(k)
}

func vapidOf(k *ecdsa.PrivateKey) (*VAPID, error) {
	pub, err := k.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	return &VAPID{priv: k, public: EncodeKey(pub)}, nil
}

// Public is the public key as browsers take it (applicationServerKey).
func (v *VAPID) Public() string { return v.public }

// Private is the private key, for keeping in the services database.
func (v *VAPID) Private() string {
	b, _ := v.priv.Bytes()
	return EncodeKey(b)
}

// Token is the signed JWT (ES256) for a push to audience aud (the
// endpoint's origin), from subject sub (a mailto: or https: address).
func (v *VAPID) Token(aud, sub string, exp time.Time) (string, error) {
	head := EncodeKey([]byte(`{"typ":"JWT","alg":"ES256"}`))
	claims, err := json.Marshal(struct {
		Aud string `json:"aud"`
		Exp int64  `json:"exp"`
		Sub string `json:"sub,omitempty"`
	}{aud, exp.Unix(), sub})
	if err != nil {
		return "", err
	}
	signed := head + "." + EncodeKey(claims)
	sum := sha256.Sum256([]byte(signed))
	der, err := ecdsa.SignASN1(rand.Reader, v.priv, sum[:])
	if err != nil {
		return "", err
	}
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &rs); err != nil {
		return "", err
	}
	sig := make([]byte, 64) // JWS wants r and s as two 32-byte numbers
	rs.R.FillBytes(sig[:32])
	rs.S.FillBytes(sig[32:])
	return signed + "." + EncodeKey(sig), nil
}

// Authorization is the Authorization header value for a push to aud.
func (v *VAPID) Authorization(aud, sub string, exp time.Time) (string, error) {
	t, err := v.Token(aud, sub, exp)
	if err != nil {
		return "", err
	}
	return "vapid t=" + t + ", k=" + v.public, nil
}

// Claims are the parts of a VAPID token a push service checks.
type Claims struct {
	Aud string `json:"aud"`
	Exp int64  `json:"exp"`
	Sub string `json:"sub"`
}

// VerifyToken checks a token's ES256 signature against the public key
// (base64url) and returns its claims: what a push service does.
func VerifyToken(token, public string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	head, err := DecodeKey(parts[0])
	if err != nil {
		return nil, err
	}
	var h struct{ Typ, Alg string }
	if err := json.Unmarshal(head, &h); err != nil || h.Alg != "ES256" {
		return nil, errors.New("not an ES256 token")
	}
	pub, err := DecodeKey(public)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
	if err != nil {
		return nil, err
	}
	sig, err := DecodeKey(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errors.New("bad signature encoding")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		return nil, err
	}
	if !ecdsa.VerifyASN1(key, sum[:], der) {
		return nil, errors.New("signature does not match")
	}
	body, err := DecodeKey(parts[1])
	if err != nil {
		return nil, err
	}
	var c Claims
	if err := json.Unmarshal(body, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// ParseAuthorization splits a "vapid t=<token>, k=<key>" header.
func ParseAuthorization(h string) (token, key string, ok bool) {
	rest, found := strings.CutPrefix(h, "vapid ")
	if !found {
		return "", "", false
	}
	for _, part := range strings.Split(rest, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "t":
			token = v
		case "k":
			key = v
		}
	}
	return token, key, token != "" && key != ""
}
