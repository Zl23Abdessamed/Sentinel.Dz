# 🛡️ Sentinel Dz

**Fearless Security. Automated Defense.**

Built for the **Innobyte 2.0 Hackathon**  
**Track A: Cybersecurity & Digital Governance**

---

## 📌 Overview

Sentinel Dz is a **socio-technical cybersecurity platform** designed for SMEs, schools, and public-sector entities in Algeria.

It solves the **“Silent Fracture”** — the dangerous delay caused when employees hide mistakes out of fear — by combining:

- AI-powered triage
- Anonymous reporting
- Automated containment
- Blockchain-based audit logging

---

## 📋 Table of Contents

- [Key Features](#-key-features)
- [Tech Stack](#-tech-stack)
- [Core Workflow](#-core-workflow)
- [Getting Started](#-getting-started)
- [Environment Variables](#-environment-variables)
- [Legal & Compliance](#-legal--compliance)

---

## ✨ Key Features

### 🤖 AI-Powered Triage & Incident Routing
- AI chat agent evaluates incidents in real time
- Assigns severity levels automatically
- Routes reports to the right people
- Provides instant mitigation steps

### 🕵️ Fearless, Anonymous Reporting
- Workers can report incidents without fear of blame
- Focus remains on systems and solutions
- Encourages transparency and early detection

### 🔗 Immutable Blockchain Audit Trail
- All actions are cryptographically hashed
- Tamper-proof logging
- Ready for regulatory audits

### 🚨 Velocity-Based Crisis Mode
- Detects rapid attack patterns
- Auto-escalates critical incidents
- Instantly alerts global administrators

### 📡 Swarm Intelligence
- Cross-department alerts
- Early warnings for emerging threats

### 🌐 Proactive Gateway Scanning
Monitors:
- Emails
- Servers
- WhatsApp APIs

Detects threats **before** user interaction.

---

## 🛠️ Tech Stack

### Frontend
- **Next.js** (React)
- Tailwind CSS
- Zustand / Context API
- WebSockets

### Backend
- **Golang** (Gin / Fiber)
- AI: Groq API
- Crypto: SHA-256
- Database: PostgreSQL (SQLite for development)

### Other
- GORM / pgx
- WebSocket real-time communication

---

## 🔄 Core Workflow

1. **Admin Setup**
   - Register organization
   - Create departments & users
   - Connect infrastructure

2. **Incident Reporting**
   - Worker submits report via AI assistant
   - AI evaluates severity
   - Report stays anonymous

3. **Triage & Logging**
   - Auto-routing to relevant managers
   - Blockchain logging of all actions

4. **Defense Amplification**
   - **Crisis Mode**: Triggered by multiple reports → system-wide alert
   - **Early Warning**: Broadcast alerts across departments

---

## 🚀 Getting Started

### ✅ Prerequisites
- Node.js (v18+)
- Go (v1.20+)
- PostgreSQL (optional — SQLite fallback available)

### 🗄️ Database Setup
```bash
createdb sentinel_db
⚙️ Backend Setup (Golang)
Bashcd backend
go mod tidy
go run ./cmd/server/main.go
Backend runs on: http://localhost:8080
💻 Frontend Setup (Next.js)
Bashcd frontend
npm install
npm run dev
Frontend runs on: http://localhost:3000

⚙️ Environment Variables
Frontend (.env.local)
envNEXT_PUBLIC_API_URL=
NEXT_PUBLIC_WS_URL=
NEXT_PUBLIC_APP_NAME=
NEXT_PUBLIC_BOT_USERNAME=
Backend (.env)
envPORT=8080
DATABASE_URL=./sentinel.db

GROQ_API_KEY=
GEMINI_API_KEY=
OLLAMA_URL=

REPORTER_HASH_SALT=
AUDIT_CHAIN_GENESIS=

TELEGRAM_BOT_TOKEN=
TELEGRAM_BOT_USERNAME=

VELOCITY_THRESHOLD_COUNT=5
VELOCITY_THRESHOLD_MINUTES=10

CORS_ALLOWED_ORIGIN=http://localhost:3000
FALLBACK_DIR=./fallbacks

📜 Legal & Compliance (Algeria)
Sentinel Dz is fully aligned with Law 18-07 — Protection of Personal Data.
✅ Guarantees

Instant breach detection
Logged mitigation actions
Tamper-proof records

🧾 Compliance Proof
Organizations can demonstrate to ANPDP that:

Incidents were detected immediately
Appropriate actions were taken
Logs were not altered


💡 Summary
Sentinel Dz turns human vulnerability into a security advantage by:

Removing fear from reporting
Automating rapid response
Ensuring full transparency
Strengthening regulatory compliance