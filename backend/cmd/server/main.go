package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/joho/godotenv"
	"gorm.io/gorm"

	"sentinel-dz/backend/internal/ai"
	"sentinel-dz/backend/internal/ai/tools"
	"sentinel-dz/backend/internal/audit"
	"sentinel-dz/backend/internal/auth"
	"sentinel-dz/backend/internal/decisiontree"
	"sentinel-dz/backend/internal/domain"
	"sentinel-dz/backend/internal/handlers"
	"sentinel-dz/backend/internal/playbooks"
	"sentinel-dz/backend/internal/repo"
	"sentinel-dz/backend/internal/telegram"
	"sentinel-dz/backend/internal/threats"
	"sentinel-dz/backend/internal/velocity"
	"sentinel-dz/backend/internal/whisper"
	"sentinel-dz/backend/internal/ws"
	"sentinel-dz/backend/seed"
)

func main() {
	_ = godotenv.Load()

	// Switch Gin to release mode unless explicitly set to debug.
	if os.Getenv("GIN_MODE") != "debug" {
		gin.SetMode(gin.ReleaseMode)
	}

	port := envOr("PORT", "8080")
	dbPath := strings.TrimPrefix(envOr("DATABASE_URL", "./sentinel.db"), "file:")
	reporterSalt := envOr("REPORTER_HASH_SALT", "dev-only-change-in-prod-please-32b")
	auditGenesis := envOr("AUDIT_CHAIN_GENESIS", "genesis-sentinel-dz-2026")
	corsOrigin := envOr("CORS_ALLOWED_ORIGIN", "http://localhost:3000")
	fallbackDir := envOr("FALLBACK_DIR", "./fallbacks")

	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	if err := db.AutoMigrate(
		&domain.Incident{},
		&domain.AuditEvent{},
		&domain.WhisperMonitoringWindow{},
		&domain.PhishingCampaign{},
		&domain.UnlockRequest{},
		&domain.User{},
		&domain.Organization{},
		&domain.Department{},
		&domain.DepartmentNotificationTarget{},
		&domain.CrisisEvent{},
		&domain.PhishingScan{},
		&domain.LogAnomaly{},
		&domain.NetworkDevice{},
		&domain.WhitelistDevice{},
	); err != nil {
		log.Fatalf("automigrate: %v", err)
	}

	aiClient := ai.NewClient(
		os.Getenv("GROQ_API_KEY"),
		os.Getenv("GEMINI_API_KEY"),
		envOr("OLLAMA_URL", ""),
		fallbackDir,
	)

	intakePromptBytes, err := os.ReadFile("./internal/ai/prompts/intake.md")
	if err != nil {
		log.Fatalf("read intake prompt: %v", err)
	}
	agentPromptBytes, err := os.ReadFile("./internal/ai/prompts/agent_system.md")
	if err != nil {
		log.Fatalf("read agent prompt: %v", err)
	}
	reportPromptBytes, err := os.ReadFile("./internal/ai/prompts/report_template.md")
	if err != nil {
		log.Fatalf("read report prompt: %v", err)
	}
	bulletinPromptBytes, err := os.ReadFile("./internal/ai/prompts/bulletin.md")
	if err != nil {
		log.Fatalf("read bulletin prompt: %v", err)
	}

	toolRegistry := tools.NewRegistry(
		tools.GetUserContext(),
		tools.CheckKnownPhishingCampaigns(),
		tools.LookupRegulatoryRequirement(),
		tools.GetEscalationChain(),
		tools.GetRealIncidentMemory(),
	)

	pb := playbooks.New()
	if err := pb.LoadDir("./playbooks"); err != nil {
		log.Printf("warn: load playbooks: %v", err)
	}

	tree, err := decisiontree.Load("./decision-trees/classification.yaml")
	if err != nil {
		log.Printf("warn: load decision tree (%v) — using nil traverser fallback", err)
		tree = nil
	}

	hub := ws.NewHub()
	chain := audit.NewChain(db, auditGenesis)
	incidentRepo := repo.NewIncidentRepo(db)
	whisperRepo := repo.NewWhisperRepo(db)
	unlockRepo := repo.NewUnlockRepo(db)
	userRepo := repo.NewUserRepo(db)
	orgRepo := repo.NewOrganizationRepo(db)
	deptRepo := repo.NewDepartmentRepo(db)
	deptTargetRepo := repo.NewDepartmentTargetRepo(db)
	counter := ai.NewCounterAuditor(aiClient)
	injection := ai.NewInjectionDetector()

	// Seed demo users + campaigns + incidents (idempotent — safe on every boot).
	if err := seed.Run(context.Background(), db, chain, reporterSalt); err != nil {
		log.Printf("warn: seed: %v", err)
	}

	jwtIssuer := auth.NewIssuer(envOr("JWT_SECRET", "dev-only-jwt-secret-change-in-prod"), envInt("JWT_EXPIRY_HOURS", 12))
	authMiddleware := auth.Middleware(jwtIssuer)

	// ── Telegram must be initialised BEFORE the report handler so the handler
	// receives a live *telegram.Bot instead of nil. ────────────────────────────
	var tgBot *telegram.Bot
	if tgBot, err = telegram.New(os.Getenv("TELEGRAM_BOT_TOKEN"), "http://localhost:"+port); err != nil {
		log.Printf("warn: telegram init: %v", err)
	}

	intake := handlers.NewIntakeHandler(
		aiClient,
		counter,
		injection,
		tree,
		pb,
		incidentRepo,
		chain,
		hub,
		string(intakePromptBytes),
		reporterSalt,
	)
	transcribe := handlers.NewTranscribeHandler(aiClient)
	agent := handlers.NewAgentHandler(aiClient, toolRegistry, string(agentPromptBytes))
	report := handlers.NewReportHandler(aiClient, incidentRepo, deptTargetRepo, tgBot, chain, hub, string(reportPromptBytes))
	bulletin := handlers.NewBulletinHandler(aiClient, incidentRepo, chain, string(bulletinPromptBytes))
	blackbox := handlers.NewBlackboxHandler(chain, incidentRepo)
	incidentH := handlers.NewIncidentHandler(incidentRepo, chain, hub)
	whisperH := handlers.NewWhisperHandler(whisperRepo, chain, hub)
	unlockH := handlers.NewUnlockHandler(unlockRepo, incidentRepo, chain, hub, reporterSalt)
	panicH := handlers.NewPanicHandler(intake)
	authH := handlers.NewAuthHandler(userRepo, orgRepo, deptRepo, jwtIssuer, false, "Lax")

	crisis := velocity.NewCrisis(db, chain, hub)
	monitor := velocity.NewMonitor(
		db,
		crisis,
		envInt("VELOCITY_THRESHOLD_COUNT", velocity.DefaultThreshold),
		envInt("VELOCITY_THRESHOLD_MINUTES", velocity.DefaultWindowMinutes),
	)
	bgCtx, cancelBg := context.WithCancel(context.Background())
	defer cancelBg()
	go monitor.Run(bgCtx)

	whisperMonitor := whisper.NewMonitor(db, whisperRepo, incidentRepo, chain)
	go whisperMonitor.Run(bgCtx)

	if tgBot != nil {
		go tgBot.Run(bgCtx)
	}

	// Initialize threat monitors
	phishingScanner := threats.NewPhishingScanner(db, aiClient, hub)
	logMonitor := threats.NewLogMonitor(db, aiClient, hub, envOr("LOG_FILE_PATH", "./server.log"))
	networkScanner := threats.NewNetworkScanner(db, hub, envOr("NETWORK_SUBNET", "192.168.1.0/24"))

	// Start threat monitors as goroutines
	go logMonitor.Run(bgCtx)
	go networkScanner.Run(bgCtx)

	// Threat handlers
	threatH := handlers.NewThreatsHandler(db)
	_ = phishingScanner // Keep reference in scope

	r := gin.Default()
	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{corsOrigin},
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Authorization"},
		AllowCredentials: true,
	}))

	r.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status":          "ok",
			"service":         "sentinel-dz",
			"version":         "0.1.0",
			"ws_clients":      hub.Count(),
			"groq_configured": os.Getenv("GROQ_API_KEY") != "",
			"tg_configured":   tgBot != nil,
			"db_path":         dbPath,
		})
	})

	api := r.Group("/api")

	// ── Public intake paths (no session required — reporters may be anonymous).
	api.POST("/intake", intake.Handle)
	api.POST("/panic", panicH.Handle)
	api.POST("/transcribe", transcribe.Handle)

	// ── AI endpoints: require a valid session so they can't be abused freely.
	api.POST("/agent", authMiddleware, agent.Handle)
	api.POST("/bulletin", authMiddleware, bulletin.Handle)

	// ── Incident management: auth required for all read/write operations.
	api.GET("/incidents", authMiddleware, incidentH.List)
	api.GET("/incident/:id", authMiddleware, incidentH.Get)
	api.POST("/incident/:id/ack", authMiddleware, incidentH.Acknowledge)
	api.POST("/incident/:id/escalate", authMiddleware, incidentH.Escalate)
	api.POST("/incident/:id/close", authMiddleware, incidentH.Close)
	api.POST("/incident/:id/report", authMiddleware, report.Handle)
	api.POST("/incident/:id/unlock-request", authMiddleware, unlockH.Request)
	api.POST("/incident/:id/unlock-approve", authMiddleware, unlockH.Approve)
	api.GET("/incident/:id/unlock", authMiddleware, unlockH.State)

	// ── Whisper (auth required — only analysts should see these).
	api.GET("/whispers", authMiddleware, whisperH.List)
	api.GET("/whisper/:id", authMiddleware, whisperH.Get)
	api.POST("/whisper/:id/signal", authMiddleware, whisperH.AppendSignal)

	// ── Audit blackbox: auth required; export further restricted to ADMIN.
	api.GET("/blackbox/verify", authMiddleware, blackbox.Verify)
	api.GET("/blackbox/export", authMiddleware, auth.RequireRoles("ADMIN"), blackbox.Export)
	api.GET("/blackbox", authMiddleware, blackbox.List)

	// ── Auth routes.
	api.POST("/auth/login", authH.Login)
	api.POST("/auth/admin-signup", authH.AdminSignup)
	api.POST("/auth/logout", authH.Logout)
	api.GET("/auth/me", authMiddleware, authH.Me)
	api.GET("/admin/departments", authMiddleware, auth.RequireRoles("ADMIN"), authH.ListDepartments)
	api.POST("/admin/departments", authMiddleware, auth.RequireRoles("ADMIN"), authH.CreateDepartment)
	api.GET("/admin/workers", authMiddleware, auth.RequireRoles("ADMIN"), authH.ListWorkers)
	api.POST("/admin/workers", authMiddleware, auth.RequireRoles("ADMIN"), authH.CreateWorker)

	// Manual trigger for the live demo so we don't have to wait up to 30s for
	// the next scheduled poll. Returns immediately.
	api.POST("/velocity/scan", authMiddleware, func(c *gin.Context) {
		if err := monitor.ScanNow(c.Request.Context()); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true, "scanned_at": "now"})
	})

	// ── Threat monitoring endpoints
	api.GET("/threats/phishing", authMiddleware, threatH.ListPhishingScans)
	api.GET("/threats/phishing/:id", authMiddleware, threatH.GetPhishingScan)
	api.GET("/threats/anomalies", authMiddleware, threatH.ListLogAnomalies)
	api.GET("/threats/devices", authMiddleware, threatH.ListNetworkDevices)
	api.GET("/threats/whitelist", authMiddleware, threatH.ListWhitelist)
	api.POST("/threats/whitelist", authMiddleware, threatH.AddWhitelistDevice)
	api.DELETE("/threats/whitelist/:mac", authMiddleware, threatH.RemoveWhitelistDevice)

	// ── Webhook for WhatsApp (Twilio will POST to this)
	api.POST("/webhooks/whatsapp", func(c *gin.Context) {
		from := c.PostForm("From")
		body := c.PostForm("Body")
		if err := phishingScanner.HandleWhatsAppWebhook(c.Request.Context(), from, body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true})
	})

	r.GET("/ws", hub.Upgrade)

	log.Printf("sentinel-dz listening on :%s (db=%s, cors=%s, fallback=%s, tg=%v)",
		port, dbPath, corsOrigin, fallbackDir, tgBot != nil)
	if err := r.Run(":" + port); err != nil {
		log.Fatalf("gin run: %v", err)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
