package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PBKDF2-HMAC-SHA256 (RFC 2898), implemented with stdlib only.
func pbkdf2(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha256.Size
	numBlocks := (keyLen + hLen - 1) / hLen
	var dk []byte
	for block := 1; block <= numBlocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		var blk [4]byte
		binary.BigEndian.PutUint32(blk[:], uint32(block))
		mac.Write(blk[:])
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

const pbkdf2Iter = 210000

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	dk := pbkdf2([]byte(pw), salt, pbkdf2Iter, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iter,
		base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(dk))
}

func verifyPassword(pw, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1000 || iter > 5000000 {
		return false
	}
	salt, err1 := base64.StdEncoding.DecodeString(parts[2])
	want, err2 := base64.StdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil {
		return false
	}
	got := pbkdf2([]byte(pw), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

type session struct {
	csrf    string
	expires time.Time
}

type authStore struct {
	mu       sync.Mutex
	sessions map[string]*session
	failures map[string][]time.Time
}

func newAuthStore() *authStore {
	return &authStore{sessions: map[string]*session{}, failures: map[string][]time.Time{}}
}

func (a *authStore) create() (string, *session) {
	id := randString(48)
	s := &session{csrf: randString(32), expires: time.Now().Add(12 * time.Hour)}
	a.mu.Lock()
	a.sessions[id] = s
	a.mu.Unlock()
	return id, s
}

func (a *authStore) get(id string) *session {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[id]
	if s == nil || time.Now().After(s.expires) {
		delete(a.sessions, id)
		return nil
	}
	return s
}

func (a *authStore) destroy(id string) {
	a.mu.Lock()
	delete(a.sessions, id)
	a.mu.Unlock()
}

// rateLimited: max 10 failed logins per IP per 5 minutes.
func (a *authStore) rateLimited(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	cutoff := time.Now().Add(-5 * time.Minute)
	var keep []time.Time
	for _, t := range a.failures[ip] {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	a.failures[ip] = keep
	return len(keep) >= 10
}

func (a *authStore) recordFailure(ip string) {
	a.mu.Lock()
	a.failures[ip] = append(a.failures[ip], time.Now())
	a.mu.Unlock()
}
