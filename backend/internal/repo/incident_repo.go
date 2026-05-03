package repo

import (
	"context"
	"encoding/json"
	"time"

	"gorm.io/gorm"

	"sentinel-dz/backend/internal/domain"
)

// IncidentRepo is the persistence interface used by handlers. Stays an
// interface so the handler layer can be unit-tested with an in-memory fake.
type IncidentRepo interface {
	Create(ctx context.Context, i *domain.Incident) error
	GetByID(ctx context.Context, id string) (*domain.Incident, error)

	// List returns the most recent incidents across all organisations (admin /
	// demo use). Prefer ListByOrganization for regular authenticated requests.
	List(ctx context.Context, limit int) ([]domain.Incident, error)

	// ListByOrganization returns incidents scoped to a single organisation,
	// ordered newest-first. Use this for all authenticated analyst/responder
	// requests — it prevents cross-tenant data leakage.
	ListByOrganization(ctx context.Context, organizationID string, limit int) ([]domain.Incident, error)

	UpdateStatus(ctx context.Context, id string, status domain.IncidentStatus) error
	SetDepartment(ctx context.Context, id string, departmentID string) error
	MarkResolved(ctx context.Context, id string) error
	MarkAcknowledged(ctx context.Context, id string) error
}

// WhisperRepo isolates Whisper Mode persistence so the regular incident
// repository stays focused. All windows live in the same SQLite database.
type WhisperRepo interface {
	CreateWindow(ctx context.Context, w *domain.WhisperMonitoringWindow) error
	ListActiveWindows(ctx context.Context, limit int) ([]domain.WhisperMonitoringWindow, error)
	GetWindow(ctx context.Context, id string) (*domain.WhisperMonitoringWindow, error)
	UpdateStatus(ctx context.Context, id string, status string) error
	AppendSignal(ctx context.Context, id string, signalJSON string) error
	ListExpiredWindows(ctx context.Context, now time.Time) ([]domain.WhisperMonitoringWindow, error)
}

// UnlockRepo persists 2-of-3 unlock requests for sealed identities.
type UnlockRepo interface {
	Create(ctx context.Context, r *domain.UnlockRequest) error
	GetByIncident(ctx context.Context, incidentID string) (*domain.UnlockRequest, error)
	Update(ctx context.Context, r *domain.UnlockRequest) error
}

// UserRepo handles auth.User CRUD.
type UserRepo interface {
	Create(ctx context.Context, u *domain.User) error
	GetByEmail(ctx context.Context, email string) (*domain.User, error)
	GetByID(ctx context.Context, id string) (*domain.User, error)
	ListByOrganization(ctx context.Context, organizationID string) ([]domain.User, error)
}

type OrganizationRepo interface {
	Create(ctx context.Context, org *domain.Organization) error
	GetByID(ctx context.Context, id string) (*domain.Organization, error)
	GetBySlug(ctx context.Context, slug string) (*domain.Organization, error)
}

type DepartmentRepo interface {
	Create(ctx context.Context, dept *domain.Department) error
	GetByID(ctx context.Context, id string) (*domain.Department, error)
	ListByOrganization(ctx context.Context, organizationID string) ([]domain.Department, error)
}

type DepartmentTargetRepo interface {
	Create(ctx context.Context, target *domain.DepartmentNotificationTarget) error
	ListByDepartment(ctx context.Context, departmentID string) ([]domain.DepartmentNotificationTarget, error)
}

// ============================================================================
// GormIncidentRepo
// ============================================================================

type GormIncidentRepo struct {
	db *gorm.DB
}

func NewIncidentRepo(db *gorm.DB) *GormIncidentRepo {
	return &GormIncidentRepo{db: db}
}

func (r *GormIncidentRepo) Create(ctx context.Context, i *domain.Incident) error {
	return r.db.WithContext(ctx).Create(i).Error
}

func (r *GormIncidentRepo) GetByID(ctx context.Context, id string) (*domain.Incident, error) {
	var i domain.Incident
	if err := r.db.WithContext(ctx).Where("id = ?", id).First(&i).Error; err != nil {
		return nil, err
	}
	return &i, nil
}

func (r *GormIncidentRepo) List(ctx context.Context, limit int) ([]domain.Incident, error) {
	if limit <= 0 {
		limit = 100
	}
	var out []domain.Incident
	err := r.db.WithContext(ctx).Order("created_at DESC").Limit(limit).Find(&out).Error
	return out, err
}

// ListByOrganization is the tenant-safe equivalent of List. The handler should
// call this whenever the requesting user has an organisation ID in their JWT.
func (r *GormIncidentRepo) ListByOrganization(ctx context.Context, organizationID string, limit int) ([]domain.Incident, error) {
	if limit <= 0 {
		limit = 100
	}
	var out []domain.Incident
	err := r.db.WithContext(ctx).
		Where("organization_id = ?", organizationID).
		Order("created_at DESC").
		Limit(limit).
		Find(&out).Error
	return out, err
}

func (r *GormIncidentRepo) UpdateStatus(ctx context.Context, id string, status domain.IncidentStatus) error {
	return r.db.WithContext(ctx).
		Model(&domain.Incident{}).
		Where("id = ?", id).
		Update("status", status).Error
}

func (r *GormIncidentRepo) SetDepartment(ctx context.Context, id, departmentID string) error {
	return r.db.WithContext(ctx).
		Model(&domain.Incident{}).
		Where("id = ?", id).
		Update("department_id", departmentID).Error
}

// MarkResolved sets status=RESOLVED and stamps closed_at if not already set.
// Idempotent — calling twice is safe.
func (r *GormIncidentRepo) MarkResolved(ctx context.Context, id string) error {
	now := time.Now().UTC()
	return r.db.WithContext(ctx).
		Model(&domain.Incident{}).
		Where("id = ? AND closed_at IS NULL", id).
		Updates(map[string]any{
			"status":    domain.StatusResolved,
			"closed_at": now,
		}).Error
}

// MarkAcknowledged stamps acknowledged_at and moves status to IN_PROGRESS.
func (r *GormIncidentRepo) MarkAcknowledged(ctx context.Context, id string) error {
	now := time.Now().UTC()
	return r.db.WithContext(ctx).
		Model(&domain.Incident{}).
		Where("id = ? AND acknowledged_at IS NULL", id).
		Updates(map[string]any{
			"status":          domain.StatusInProgress,
			"acknowledged_at": now,
		}).Error
}

// ============================================================================
// GormWhisperRepo
// ============================================================================

type GormWhisperRepo struct{ db *gorm.DB }

func NewWhisperRepo(db *gorm.DB) *GormWhisperRepo { return &GormWhisperRepo{db: db} }

func (r *GormWhisperRepo) CreateWindow(ctx context.Context, w *domain.WhisperMonitoringWindow) error {
	return r.db.WithContext(ctx).Create(w).Error
}

func (r *GormWhisperRepo) ListActiveWindows(ctx context.Context, limit int) ([]domain.WhisperMonitoringWindow, error) {
	if limit <= 0 {
		limit = 100
	}
	var out []domain.WhisperMonitoringWindow
	err := r.db.WithContext(ctx).
		Where("status = ?", "ACTIVE").
		Order("opened_at DESC").
		Limit(limit).
		Find(&out).Error
	return out, err
}

func (r *GormWhisperRepo) GetWindow(ctx context.Context, id string) (*domain.WhisperMonitoringWindow, error) {
	var w domain.WhisperMonitoringWindow
	if err := r.db.WithContext(ctx).Where("id = ?", id).First(&w).Error; err != nil {
		return nil, err
	}
	return &w, nil
}

func (r *GormWhisperRepo) UpdateStatus(ctx context.Context, id, status string) error {
	return r.db.WithContext(ctx).
		Model(&domain.WhisperMonitoringWindow{}).
		Where("id = ?", id).
		Update("status", status).Error
}

// AppendSignal pushes a JSON entry onto correlating_signals (stored as a
// JSON array string for SQLite simplicity).
func (r *GormWhisperRepo) AppendSignal(ctx context.Context, id, signalJSON string) error {
	w, err := r.GetWindow(ctx, id)
	if err != nil {
		return err
	}
	signals := []map[string]any{}
	if w.CorrelatingSignals != "" {
		_ = json.Unmarshal([]byte(w.CorrelatingSignals), &signals)
	}
	var newSig map[string]any
	if err := json.Unmarshal([]byte(signalJSON), &newSig); err != nil {
		return err
	}
	signals = append(signals, newSig)
	out, _ := json.Marshal(signals)
	return r.db.WithContext(ctx).
		Model(&domain.WhisperMonitoringWindow{}).
		Where("id = ?", id).
		Update("correlating_signals", string(out)).Error
}

func (r *GormWhisperRepo) ListExpiredWindows(ctx context.Context, now time.Time) ([]domain.WhisperMonitoringWindow, error) {
	var out []domain.WhisperMonitoringWindow
	err := r.db.WithContext(ctx).
		Where("status = ? AND expires_at <= ?", "ACTIVE", now).
		Find(&out).Error
	return out, err
}

// ============================================================================
// GormUnlockRepo
// ============================================================================

type GormUnlockRepo struct{ db *gorm.DB }

func NewUnlockRepo(db *gorm.DB) *GormUnlockRepo { return &GormUnlockRepo{db: db} }

func (r *GormUnlockRepo) Create(ctx context.Context, req *domain.UnlockRequest) error {
	return r.db.WithContext(ctx).Create(req).Error
}

func (r *GormUnlockRepo) GetByIncident(ctx context.Context, incidentID string) (*domain.UnlockRequest, error) {
	var u domain.UnlockRequest
	err := r.db.WithContext(ctx).
		Where("incident_id = ?", incidentID).
		Order("created_at DESC").
		First(&u).Error
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (r *GormUnlockRepo) Update(ctx context.Context, req *domain.UnlockRequest) error {
	return r.db.WithContext(ctx).Save(req).Error
}

// ============================================================================
// GormUserRepo
// ============================================================================

type GormUserRepo struct{ db *gorm.DB }

func NewUserRepo(db *gorm.DB) *GormUserRepo { return &GormUserRepo{db: db} }

func (r *GormUserRepo) Create(ctx context.Context, u *domain.User) error {
	return r.db.WithContext(ctx).Create(u).Error
}

func (r *GormUserRepo) GetByEmail(ctx context.Context, email string) (*domain.User, error) {
	var u domain.User
	if err := r.db.WithContext(ctx).Where("email = ?", email).First(&u).Error; err != nil {
		return nil, err
	}
	return &u, nil
}

func (r *GormUserRepo) GetByID(ctx context.Context, id string) (*domain.User, error) {
	var u domain.User
	if err := r.db.WithContext(ctx).Where("id = ?", id).First(&u).Error; err != nil {
		return nil, err
	}
	return &u, nil
}

func (r *GormUserRepo) ListByOrganization(ctx context.Context, organizationID string) ([]domain.User, error) {
	var users []domain.User
	err := r.db.WithContext(ctx).
		Where("organization_id = ?", organizationID).
		Order("created_at DESC").
		Find(&users).Error
	return users, err
}

// ============================================================================
// GormOrganizationRepo
// ============================================================================

type GormOrganizationRepo struct{ db *gorm.DB }

func NewOrganizationRepo(db *gorm.DB) *GormOrganizationRepo {
	return &GormOrganizationRepo{db: db}
}

func (r *GormOrganizationRepo) Create(ctx context.Context, org *domain.Organization) error {
	return r.db.WithContext(ctx).Create(org).Error
}

func (r *GormOrganizationRepo) GetByID(ctx context.Context, id string) (*domain.Organization, error) {
	var org domain.Organization
	if err := r.db.WithContext(ctx).Where("id = ?", id).First(&org).Error; err != nil {
		return nil, err
	}
	return &org, nil
}

func (r *GormOrganizationRepo) GetBySlug(ctx context.Context, slug string) (*domain.Organization, error) {
	var org domain.Organization
	if err := r.db.WithContext(ctx).Where("slug = ?", slug).First(&org).Error; err != nil {
		return nil, err
	}
	return &org, nil
}

// ============================================================================
// GormDepartmentRepo
// ============================================================================

type GormDepartmentRepo struct{ db *gorm.DB }

func NewDepartmentRepo(db *gorm.DB) *GormDepartmentRepo { return &GormDepartmentRepo{db: db} }

func (r *GormDepartmentRepo) Create(ctx context.Context, dept *domain.Department) error {
	return r.db.WithContext(ctx).Create(dept).Error
}

func (r *GormDepartmentRepo) GetByID(ctx context.Context, id string) (*domain.Department, error) {
	var dept domain.Department
	if err := r.db.WithContext(ctx).Where("id = ?", id).First(&dept).Error; err != nil {
		return nil, err
	}
	return &dept, nil
}

func (r *GormDepartmentRepo) ListByOrganization(ctx context.Context, organizationID string) ([]domain.Department, error) {
	var departments []domain.Department
	err := r.db.WithContext(ctx).
		Where("organization_id = ?", organizationID).
		Order("created_at DESC").
		Find(&departments).Error
	return departments, err
}

// ============================================================================
// GormDepartmentTargetRepo
// ============================================================================

type GormDepartmentTargetRepo struct{ db *gorm.DB }

func NewDepartmentTargetRepo(db *gorm.DB) *GormDepartmentTargetRepo {
	return &GormDepartmentTargetRepo{db: db}
}

func (r *GormDepartmentTargetRepo) Create(ctx context.Context, target *domain.DepartmentNotificationTarget) error {
	return r.db.WithContext(ctx).Create(target).Error
}

func (r *GormDepartmentTargetRepo) ListByDepartment(ctx context.Context, departmentID string) ([]domain.DepartmentNotificationTarget, error) {
	var targets []domain.DepartmentNotificationTarget
	err := r.db.WithContext(ctx).
		Where("department_id = ? AND enabled = ?", departmentID, true).
		Order("created_at DESC").
		Find(&targets).Error
	return targets, err
}
