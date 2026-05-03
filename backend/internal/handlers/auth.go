package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"

	"sentinel-dz/backend/internal/auth"
	"sentinel-dz/backend/internal/domain"
	"sentinel-dz/backend/internal/repo"
)

// AuthHandler exposes /api/auth/login, /api/auth/logout, /api/auth/me.
// Sets the JWT in an httpOnly cookie so the frontend never touches the token
// from JS — the browser sends it automatically on subsequent requests.
type AuthHandler struct {
	Users         repo.UserRepo
	Organizations repo.OrganizationRepo
	Departments   repo.DepartmentRepo
	Issuer        *auth.Issuer
	Secure        bool   // set true behind HTTPS
	SameSite      string // "Lax" | "Strict" | "None"
}

func NewAuthHandler(u repo.UserRepo, orgs repo.OrganizationRepo, depts repo.DepartmentRepo, issuer *auth.Issuer, secure bool, sameSite string) *AuthHandler {
	if sameSite == "" {
		sameSite = "Lax"
	}
	return &AuthHandler{Users: u, Organizations: orgs, Departments: depts, Issuer: issuer, Secure: secure, SameSite: sameSite}
}

type loginBody struct {
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required,min=4"`
}

type adminSignupBody struct {
	OrganizationName string `json:"organization_name" binding:"required,min=3,max=120"`
	OrganizationSlug string `json:"organization_slug,omitempty"`
	AdminName        string `json:"admin_name" binding:"required,min=2,max=120"`
	Email            string `json:"email" binding:"required,email"`
	Password         string `json:"password" binding:"required,min=6"`
	DepartmentName   string `json:"department_name,omitempty"`
}

type createDepartmentBody struct {
	Name string `json:"name" binding:"required,min=2,max=120"`
	Code string `json:"code,omitempty"`
}

type createWorkerBody struct {
	Name         string `json:"name" binding:"required,min=2,max=120"`
	Email        string `json:"email" binding:"required,email"`
	Password     string `json:"password" binding:"required,min=6"`
	DepartmentID string `json:"department_id,omitempty"`
	Department   string `json:"department,omitempty"`
}

// Login answers POST /api/auth/login.
func (h *AuthHandler) Login(c *gin.Context) {
	var body loginBody
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "detail": err.Error()})
		return
	}
	user, err := h.Users.GetByEmail(c.Request.Context(), body.Email)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_credentials"})
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(body.Password)); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid_credentials"})
		return
	}
	token, exp, err := h.Issuer.Sign(user.ID, user.Email, user.Role, user.OrganizationID, user.DepartmentID, user.Institution)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "sign_failed", "detail": err.Error()})
		return
	}

	c.SetSameSite(sameSiteFromString(h.SameSite))
	maxAge := int(time.Until(exp).Seconds())
	c.SetCookie(auth.CookieName, token, maxAge, "/", "", h.Secure, true)
	c.JSON(http.StatusOK, gin.H{
		"ok": true,
		"user": gin.H{
			"id":              user.ID,
			"email":           user.Email,
			"name":            user.Name,
			"role":            user.Role,
			"organization_id": user.OrganizationID,
			"department_id":   user.DepartmentID,
			"institution":     user.Institution,
		},
		"expires_at": exp,
	})
}

func (h *AuthHandler) AdminSignup(c *gin.Context) {
	var body adminSignupBody
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "detail": err.Error()})
		return
	}
	slug := body.OrganizationSlug
	if slug == "" {
		slug = slugify(body.OrganizationName)
	}
	orgID := newID("org", body.OrganizationName)
	org := &domain.Organization{ID: orgID, Name: body.OrganizationName, Slug: slug, CreatedAt: time.Now().UTC()}
	if err := h.Organizations.Create(c.Request.Context(), org); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "organization_create_failed", "detail": err.Error()})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "password_hash_failed", "detail": err.Error()})
		return
	}
	deptID := ""
	if body.DepartmentName != "" {
		deptID = newID("dept", body.DepartmentName)
		dept := &domain.Department{ID: deptID, OrganizationID: orgID, Name: body.DepartmentName, Code: slugify(body.DepartmentName), CreatedAt: time.Now().UTC()}
		if err := h.Departments.Create(c.Request.Context(), dept); err != nil {
			c.JSON(http.StatusConflict, gin.H{"error": "department_create_failed", "detail": err.Error()})
			return
		}
	}
	admin := &domain.User{
		ID:             newID("usr", body.Email),
		OrganizationID: orgID,
		DepartmentID:   deptID,
		Email:          body.Email,
		Name:           body.AdminName,
		Role:           "ADMIN",
		Institution:    body.OrganizationName,
		PasswordHash:   string(hash),
		CreatedAt:      time.Now().UTC(),
	}
	if err := h.Users.Create(c.Request.Context(), admin); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "admin_create_failed", "detail": err.Error()})
		return
	}
	token, exp, err := h.Issuer.Sign(admin.ID, admin.Email, admin.Role, admin.OrganizationID, admin.DepartmentID, admin.Institution)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "sign_failed", "detail": err.Error()})
		return
	}
	c.SetSameSite(sameSiteFromString(h.SameSite))
	c.SetCookie(auth.CookieName, token, int(time.Until(exp).Seconds()), "/", "", h.Secure, true)
	c.JSON(http.StatusOK, gin.H{"ok": true, "organization": org, "user": h.userResponse(admin), "expires_at": exp})
}

func (h *AuthHandler) CreateDepartment(c *gin.Context) {
	claims := auth.ClaimsFromContext(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthenticated"})
		return
	}
	var body createDepartmentBody
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "detail": err.Error()})
		return
	}
	admin, err := h.Users.GetByID(c.Request.Context(), claims.UserID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "user_not_found"})
		return
	}
	dept := &domain.Department{ID: newID("dept", body.Name), OrganizationID: admin.OrganizationID, Name: body.Name, Code: body.Code, CreatedAt: time.Now().UTC()}
	if dept.Code == "" {
		dept.Code = slugify(body.Name)
	}
	if err := h.Departments.Create(c.Request.Context(), dept); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "department_create_failed", "detail": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "department": dept})
}

func (h *AuthHandler) CreateWorker(c *gin.Context) {
	claims := auth.ClaimsFromContext(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthenticated"})
		return
	}
	var body createWorkerBody
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "detail": err.Error()})
		return
	}
	admin, err := h.Users.GetByID(c.Request.Context(), claims.UserID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "user_not_found"})
		return
	}
	deptID := body.DepartmentID
	if deptID == "" && body.Department != "" {
		deptID = newID("dept", body.Department)
		dept := &domain.Department{ID: deptID, OrganizationID: admin.OrganizationID, Name: body.Department, Code: slugify(body.Department), CreatedAt: time.Now().UTC()}
		if err := h.Departments.Create(c.Request.Context(), dept); err != nil {
			c.JSON(http.StatusConflict, gin.H{"error": "department_create_failed", "detail": err.Error()})
			return
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "password_hash_failed", "detail": err.Error()})
		return
	}
	worker := &domain.User{ID: newID("usr", body.Email), OrganizationID: admin.OrganizationID, DepartmentID: deptID, Email: body.Email, Name: body.Name, Role: "WORKER", Institution: admin.Institution, PasswordHash: string(hash), CreatedAt: time.Now().UTC()}
	if err := h.Users.Create(c.Request.Context(), worker); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "worker_create_failed", "detail": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "user": h.userResponse(worker)})
}

func (h *AuthHandler) ListDepartments(c *gin.Context) {
	claims := auth.ClaimsFromContext(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthenticated"})
		return
	}
	user, err := h.Users.GetByID(c.Request.Context(), claims.UserID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "user_not_found"})
		return
	}
	deps, err := h.Departments.ListByOrganization(c.Request.Context(), user.OrganizationID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed", "detail": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"count": len(deps), "departments": deps})
}

func (h *AuthHandler) ListWorkers(c *gin.Context) {
	claims := auth.ClaimsFromContext(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthenticated"})
		return
	}
	user, err := h.Users.GetByID(c.Request.Context(), claims.UserID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "user_not_found"})
		return
	}
	workers, err := h.Users.ListByOrganization(c.Request.Context(), user.OrganizationID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed", "detail": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"count": len(workers), "users": workers})
}

// Logout answers POST /api/auth/logout — clears the cookie.
func (h *AuthHandler) Logout(c *gin.Context) {
	c.SetSameSite(sameSiteFromString(h.SameSite))
	c.SetCookie(auth.CookieName, "", -1, "/", "", h.Secure, true)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// Me answers GET /api/auth/me — requires the auth middleware on the route.
func (h *AuthHandler) Me(c *gin.Context) {
	claims := auth.ClaimsFromContext(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "unauthenticated"})
		return
	}
	user, err := h.Users.GetByID(c.Request.Context(), claims.UserID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user_not_found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"id":              user.ID,
		"email":           user.Email,
		"name":            user.Name,
		"role":            user.Role,
		"organization_id": user.OrganizationID,
		"department_id":   user.DepartmentID,
		"institution":     user.Institution,
	})
}

func (h *AuthHandler) userResponse(user *domain.User) gin.H {
	return gin.H{
		"id":              user.ID,
		"email":           user.Email,
		"name":            user.Name,
		"role":            user.Role,
		"organization_id": user.OrganizationID,
		"department_id":   user.DepartmentID,
		"institution":     user.Institution,
	}
}

func slugify(in string) string {
	out := strings.ToLower(strings.TrimSpace(in))
	out = strings.ReplaceAll(out, " ", "-")
	out = strings.ReplaceAll(out, "_", "-")
	return strings.Trim(out, "-")
}

func newID(prefix, value string) string {
	sum := sha256.Sum256([]byte(prefix + ":" + value + ":" + time.Now().UTC().Format(time.RFC3339Nano)))
	return prefix + "-" + hex.EncodeToString(sum[:6])
}

func sameSiteFromString(s string) http.SameSite {
	switch s {
	case "Strict":
		return http.SameSiteStrictMode
	case "None":
		return http.SameSiteNoneMode
	}
	return http.SameSiteLaxMode
}
