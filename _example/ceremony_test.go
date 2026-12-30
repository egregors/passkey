package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

type testWebAuthnClient struct {
	t      *testing.T
	mux    *http.ServeMux
	origin string
	rpHash [sha256.Size]byte
	credID []byte
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	userID string
}

func newTestWebAuthnClient(t *testing.T, mux *http.ServeMux, origin, rpID string, credID []byte) *testWebAuthnClient {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return &testWebAuthnClient{
		t:      t,
		mux:    mux,
		origin: origin,
		rpHash: sha256.Sum256([]byte(rpID)),
		credID: credID,
		pub:    pub,
		priv:   priv,
	}
}

func (c *testWebAuthnClient) do(method, path string, body any, jar []*http.Cookie) *httptest.ResponseRecorder {
	c.t.Helper()
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		require.NoError(c.t, err)
	}
	req := httptest.NewRequest(method, c.origin+path, bytes.NewReader(data))
	if method == http.MethodPost {
		req.Header.Set("Origin", c.origin)
		req.Header.Set("Content-Type", "application/json")
	}
	for _, cookie := range jar {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	c.mux.ServeHTTP(rec, req)
	return rec
}

func (c *testWebAuthnClient) register(username string) {
	c.t.Helper()
	begin := c.do(http.MethodPost, "/api/passkey/registerBegin", map[string]string{"username": username}, nil)
	require.Equal(c.t, http.StatusOK, begin.Code, begin.Body.String())

	challenge, userID := decodeChallengeOptions(c.t, begin)
	c.userID = userID

	encode := base64.RawURLEncoding.EncodeToString
	clientData, err := json.Marshal(map[string]string{"type": "webauthn.create", "challenge": challenge, "origin": c.origin})
	require.NoError(c.t, err)

	authData := append([]byte{}, c.rpHash[:]...)
	authData = append(authData, 0x45, 0, 0, 0, 0)
	authData = append(authData, make([]byte, 16)...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(c.credID)))
	authData = append(authData, c.credID...)
	coseKey, err := cbor.Marshal(map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(c.pub)})
	require.NoError(c.t, err)
	authData = append(authData, coseKey...)

	attestation, err := cbor.Marshal(map[string]any{"fmt": "none", "authData": authData, "attStmt": map[string]any{}})
	require.NoError(c.t, err)

	finish := c.do(http.MethodPost, "/api/passkey/registerFinish", map[string]any{
		"id": encode(c.credID), "rawId": encode(c.credID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": encode(clientData), "attestationObject": encode(attestation), "transports": []string{"internal"}},
	}, begin.Result().Cookies())
	require.Equal(c.t, http.StatusOK, finish.Code, finish.Body.String())
}

func (c *testWebAuthnClient) login(username string, signCount uint32) *http.Cookie {
	c.t.Helper()
	begin := c.do(http.MethodPost, "/api/passkey/loginBegin", map[string]string{"username": username}, nil)
	require.Equal(c.t, http.StatusOK, begin.Code, begin.Body.String())

	challenge, _ := decodeChallengeOptions(c.t, begin)
	encode := base64.RawURLEncoding.EncodeToString
	clientData, err := json.Marshal(map[string]string{"type": "webauthn.get", "challenge": challenge, "origin": c.origin})
	require.NoError(c.t, err)

	authData := append([]byte{}, c.rpHash[:]...)
	authData = binary.BigEndian.AppendUint32(append(authData, 0x05), signCount)
	clientHash := sha256.Sum256(clientData)
	signature := ed25519.Sign(c.priv, append(append([]byte{}, authData...), clientHash[:]...))

	finish := c.do(http.MethodPost, "/api/passkey/loginFinish", map[string]any{
		"id": encode(c.credID), "rawId": encode(c.credID), "type": "public-key",
		"response": map[string]string{"clientDataJSON": encode(clientData), "authenticatorData": encode(authData), "signature": encode(signature), "userHandle": c.userID},
	}, begin.Result().Cookies())
	require.Equal(c.t, http.StatusOK, finish.Code, finish.Body.String())

	for _, cookie := range finish.Result().Cookies() {
		if cookie.MaxAge > 0 {
			return cookie
		}
	}
	c.t.Fatal("login response missing user session cookie")
	return nil
}

func decodeChallengeOptions(t *testing.T, rec *httptest.ResponseRecorder) (challenge, userID string) {
	t.Helper()
	var result struct {
		PublicKey struct {
			Challenge string
			User      struct{ ID string }
		}
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
	require.NotEmpty(t, result.PublicKey.Challenge)
	return result.PublicKey.Challenge, result.PublicKey.User.ID
}
