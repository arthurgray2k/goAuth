package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

var (
	// ErrInvalidHash is returned when a hash is not in the expected format.
	ErrInvalidHash = errors.New("password: the encoded hash is not in the correct format")
	// ErrIncompatibleVersion is returned when the argon2 version doesn't match.
	ErrIncompatibleVersion = errors.New("password: incompatible version of argon2")
	// ErrMismatchedHash is returned when a password verification fails.
	ErrMismatchedHash = errors.New("password: password does not match")
	// ErrUnsupportedAlgorithm is returned when the hash algorithm is unknown.
	ErrUnsupportedAlgorithm = errors.New("password: unsupported hash algorithm")
)

// Hasher defines the interface for hashing and verifying passwords.
type Hasher interface {
	Hash(password string) (string, error)
	Verify(password, encodedHash string) error
}

// Argon2Config holds the parameters for the Argon2id hashing algorithm.
type Argon2Config struct {
	Time    uint32
	Memory  uint32
	Threads uint8
	KeyLen  uint32
	SaltLen uint32
}

// DefaultArgon2Config provides sensible defaults for Argon2id.
var DefaultArgon2Config = Argon2Config{
	Time:    1,
	Memory:  64 * 1024,
	Threads: 4,
	KeyLen:  32,
	SaltLen: 16,
}

type argon2Hasher struct {
	config Argon2Config
}

// NewArgon2Hasher creates a new Hasher using Argon2id.
func NewArgon2Hasher(config Argon2Config) Hasher {
	return &argon2Hasher{config: config}
}

// Hash securely hashes the password using Argon2id.
func (h *argon2Hasher) Hash(password string) (string, error) {
	salt := make([]byte, h.config.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("password: failed to generate salt: %w", err)
	}

	hash := argon2.IDKey([]byte(password), salt, h.config.Time, h.config.Memory, h.config.Threads, h.config.KeyLen)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)

	encodedHash := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, h.config.Memory, h.config.Time, h.config.Threads, b64Salt, b64Hash)

	return encodedHash, nil
}

// Verify checks if the provided password matches the Argon2id encoded hash.
func (h *argon2Hasher) Verify(password, encodedHash string) error {
	vals := strings.Split(encodedHash, "$")
	if len(vals) != 6 {
		return ErrInvalidHash
	}

	if vals[1] != "argon2id" {
		return ErrUnsupportedAlgorithm
	}

	var version int
	_, err := fmt.Sscanf(vals[2], "v=%d", &version)
	if err != nil {
		return ErrInvalidHash
	}
	if version != argon2.Version {
		return ErrIncompatibleVersion
	}

	var memory uint32
	var time uint32
	var threads uint8
	_, err = fmt.Sscanf(vals[3], "m=%d,t=%d,p=%d", &memory, &time, &threads)
	if err != nil {
		return ErrInvalidHash
	}

	salt, err := base64.RawStdEncoding.DecodeString(vals[4])
	if err != nil {
		return ErrInvalidHash
	}

	decodedHash, err := base64.RawStdEncoding.DecodeString(vals[5])
	if err != nil {
		return ErrInvalidHash
	}

	hash := argon2.IDKey([]byte(password), salt, time, memory, threads, uint32(len(decodedHash)))

	if subtle.ConstantTimeCompare(decodedHash, hash) == 1 {
		return nil
	}

	return ErrMismatchedHash
}

// BcryptCostTesting is a lower cost used to speed up unit tests.
const BcryptCostTesting = bcrypt.MinCost

type bcryptHasher struct {
	cost int
}

// NewBcryptHasher creates a new Hasher using bcrypt.
func NewBcryptHasher(cost int) Hasher {
	if cost == 0 {
		cost = bcrypt.DefaultCost
	}
	return &bcryptHasher{cost: cost}
}

// Hash securely hashes the password using bcrypt.
func (h *bcryptHasher) Hash(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), h.cost)
	if err != nil {
		return "", fmt.Errorf("password: failed to generate bcrypt hash: %w", err)
	}
	return string(bytes), nil
}

// Verify checks if the provided password matches the bcrypt encoded hash.
func (h *bcryptHasher) Verify(password, encodedHash string) error {
	err := bcrypt.CompareHashAndPassword([]byte(encodedHash), []byte(password))
	if err != nil {
		return ErrMismatchedHash
	}
	return nil
}

// UniversalVerify is a utility function to verify a hash without knowing the algorithm ahead of time.
// It checks the prefix to determine if it's argon2id or bcrypt.
func UniversalVerify(password, encodedHash string) error {
	if strings.HasPrefix(encodedHash, "$argon2id$") {
		return NewArgon2Hasher(DefaultArgon2Config).Verify(password, encodedHash)
	}
	if strings.HasPrefix(encodedHash, "$2a$") || strings.HasPrefix(encodedHash, "$2b$") || strings.HasPrefix(encodedHash, "$2y$") {
		return NewBcryptHasher(bcrypt.DefaultCost).Verify(password, encodedHash)
	}
	return ErrUnsupportedAlgorithm
}
