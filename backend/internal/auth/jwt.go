package auth

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Claims is the JWT payload — keep it small, JWT in cookies has size limits.
type Claims struct {
	UserID         string `json:"uid"`
	Email          string `json:"email"`
	Role           string `json:"role"`
	OrganizationID string `json:"org,omitempty"`
	DepartmentID   string `json:"dept,omitempty"`
	Institution    string `json:"inst,omitempty"`
	jwt.RegisteredClaims
}

// Issuer signs / verifies JWTs with the configured HMAC secret. Mount it on
// the auth handler and on the middleware so they share signing keys.
type Issuer struct {
	secret  []byte
	expiryH int
}

func NewIssuer(secret string, expiryHours int) *Issuer {
	if expiryHours <= 0 {
		expiryHours = 12
	}
	return &Issuer{secret: []byte(secret), expiryH: expiryHours}
}

func (i *Issuer) Sign(uid, email, role, organizationID, departmentID, institution string) (string, time.Time, error) {
	exp := time.Now().UTC().Add(time.Duration(i.expiryH) * time.Hour)
	c := Claims{
		UserID:         uid,
		Email:          email,
		Role:           role,
		OrganizationID: organizationID,
		DepartmentID:   departmentID,
		Institution:    institution,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(time.Now().UTC()),
			Issuer:    "sentinel-dz",
			Subject:   uid,
		},
	}
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
	signed, err := t.SignedString(i.secret)
	return signed, exp, err
}

func (i *Issuer) Parse(tokenStr string) (*Claims, error) {
	parsed, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return i.secret, nil
	})
	if err != nil {
		return nil, err
	}
	c, ok := parsed.Claims.(*Claims)
	if !ok || !parsed.Valid {
		return nil, errors.New("invalid claims")
	}
	return c, nil
}
