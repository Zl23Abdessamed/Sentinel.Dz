package auth

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

const (
	CookieName = "sentinel_session"
	ctxKey     = "auth_claims"
)

// Middleware reads the JWT cookie, validates it, and exposes the claims via
// gin.Context. Routes that don't require auth shouldn't mount it. Required
// roles can be checked downstream with ClaimsFromContext.
func Middleware(issuer *Issuer) gin.HandlerFunc {
	return func(c *gin.Context) {
		ck, err := c.Cookie(CookieName)
		if err != nil || ck == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthenticated"})
			return
		}
		claims, err := issuer.Parse(ck)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_token", "detail": err.Error()})
			return
		}
		c.Set(ctxKey, claims)
		c.Next()
	}
}

// RequireRoles guards a route to specific roles. Use after Middleware().
func RequireRoles(roles ...string) gin.HandlerFunc {
	allowed := map[string]bool{}
	for _, r := range roles {
		allowed[r] = true
	}
	return func(c *gin.Context) {
		claims := ClaimsFromContext(c)
		if claims == nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unauthenticated"})
			return
		}
		if !allowed[claims.Role] {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "forbidden_role", "role": claims.Role})
			return
		}
		c.Next()
	}
}

func ClaimsFromContext(c *gin.Context) *Claims {
	v, ok := c.Get(ctxKey)
	if !ok {
		return nil
	}
	claims, _ := v.(*Claims)
	return claims
}
