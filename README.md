# PhishGuard – AI-Powered Phishing Website Detection Platform

PhishGuard is a full-stack cybersecurity web application for analyzing suspicious URLs, calculating explainable risk scores (`0–100`), inspecting TLS/SSL certificates, querying RDAP domain registration age, tracing SSRF-safe HTTP redirects, and correlating external threat intelligence feeds.

## Project Structure

```text
phishguard/
├── backend/
│   ├── config/          # Environment and dual-mode SQL adapter (MySQL / SQLite)
│   ├── controllers/     # REST controllers (auth, scans, profile, threats, admin)
│   ├── middleware/      # JWT/Cookie auth, CSRF checks, and rate limiters
│   ├── models/          # Parameterized SQL data models
│   ├── routes/          # Express route definitions
│   ├── services/        # Phishing detection engine & threat intelligence feeds
│   ├── utils/           # SSRF guard and URL lexical feature extraction
│   ├── app.ts           # Express app configuration
│   └── server.ts        # Standalone backend entry point
├── database/
│   └── schema.sql       # Complete MySQL DDL script for phishguard_db
├── src/
│   ├── assets/          # Generated visual assets
│   ├── components/      # Reusable UI components (ScanReportView, StatusIndicator, ProtectedRoute)
│   ├── hooks/           # AuthContext provider
│   ├── layouts/         # DashboardLayout with responsive navigation
│   ├── pages/           # Landing, Auth, Dashboard, Scanner, History, Threat Intel, Awareness, Profile, Admin
│   ├── services/        # Axios API client
│   └── types/           # Shared TypeScript interfaces
├── server.ts            # Unified full-stack Express + Vite server (port 3000)
├── .env.example
└── README.md
```

## Installation & Running

1. Install dependencies:
   ```bash
   npm install
   ```

2. Configure environment variables (copy `.env.example` to `.env` if running locally):
   ```bash
   cp .env.example .env
   ```

3. Start the full-stack development server (Express API + Vite frontend on port `3000`):
   ```bash
   npm run dev
   ```

4. Build for production and start:
   ```bash
   npm run build
   npm start
   ```

## Connecting MySQL (`phishguard_db`)

By default in local/preview environments without a running MySQL server, PhishGuard uses Node's built-in embedded SQLite engine (`./database/phishguard.sqlite`) with the identical table layout.

To connect a MySQL 8+ server:

1. Create the database and tables using the provided schema script:
   ```bash
   mysql -u root -p < database/schema.sql
   ```
2. Set the following variables in your `.env` or runtime secrets:
   ```env
   DB_CLIENT=mysql
   DB_HOST=127.0.0.1
   DB_PORT=3306
   DB_USER=your_mysql_user
   DB_PASSWORD=your_mysql_password
   DB_NAME=phishguard_db
   ```
3. Restart the server (`npm run dev` or `npm start`).

## Optional Threat Intelligence Keys

- `GOOGLE_SAFE_BROWSING_API_KEY`: Enables Google Safe Browsing API v4 lookups.
- `PHISHTANK_API_KEY`: Enables PhishTank URL verification.
- `OPENPHISH_FEED_URL`: Defaults to `https://openphish.com/feed.txt` (cached in memory for 30 minutes).
- `ADMIN_PASSCODE`: Optional shared passcode protecting `/api/auth/admin-claim` when bootstrapping administrators.

## REST API Documentation

### Authentication (`/api/auth`)
- `POST /api/auth/register` — Register a standard user account (`{ name, email, password }`).
- `POST /api/auth/login` — Authenticate and receive JWT + `HttpOnly` session cookie.
- `POST /api/auth/logout` — Clear session cookie.
- `GET /api/auth/me` — Return authenticated user and `user_settings`.
- `GET /api/auth/admin-status` — Check whether an initial administrator exists.
- `POST /api/auth/admin-claim` — One-time initial administrator setup (locks after claim unless `ADMIN_PASSCODE` is configured).
- `POST /api/auth/forgot-password` — Create a SHA-256 hashed password reset request.
- `POST /api/auth/reset-password` — Redeem reset token with a new password.

### URL Scanning & History (`/api/scans`)
- `GET /api/scans/public-stats` — Public aggregate counts from `scan_history` and `threat_reports`.
- `POST /api/scans/analyze` — Inspect a URL (`{ url }`) with SSRF protection, lexical/TLS/RDAP/redirect/threat-feed analysis.
- `GET /api/scans/dashboard-stats` — Authenticated user KPIs, 14-day trend, and recent scans.
- `GET /api/scans/history` — Search (`?search=`) and filter (`?classification=Safe|Suspicious|Phishing`) user scan history.
- `GET /api/scans/history/:id` — Retrieve full detailed scan report.
- `DELETE /api/scans/history/:id` — Delete a scan record owned by the user.

### Profile & Settings (`/api/profile`)
- `GET /api/profile` — Get user profile and alert preferences.
- `PUT /api/profile` — Update name and email.
- `PUT /api/profile/password` — Change account password (verifies current bcrypt hash).
- `PUT /api/profile/settings` — Update `notification_enabled`, `high_risk_alerts`, and `auto_report_phishing`.

### Threat Intelligence (`/api/threats`)
- `GET /api/threats` — Retrieve OpenPhish feed samples, verified community reports, flagged domains, category stats, and API logs.
- `POST /api/threats/reports` — Authenticated users submit a suspicious URL (`{ url, threatType, description }`).

### Admin Console (`/api/admin`, requires `role === 'admin'`)
- `GET /api/admin/analytics` — Platform-wide totals, daily scan volume, and API logs.
- `GET /api/admin/users` — List all users and scan counts.
- `PATCH /api/admin/users/:id/role` — Promote or demote user role (`user` | `admin`).
- `DELETE /api/admin/users/:id` — Delete a user account.
- `GET /api/admin/scans` — List all scan records across the platform.
- `DELETE /api/admin/scans/:id` — Delete any scan record.
- `GET /api/admin/reports` — List community threat reports.
- `PATCH /api/admin/reports/:id` — Set report status (`pending` | `verified` | `dismissed`).
- `DELETE /api/admin/reports/:id` — Delete a threat report.
