# IDS - Intrusion Detection System

A modern, real-time Intrusion Detection System (IDS) built with PHP 8, MySQL, Bootstrap 5, and Chart.js. Monitors authentication logs, detects brute-force attacks, flags suspicious login activities, and alerts administrators through a responsive web dashboard.

![PHP](https://img.shields.io/badge/PHP-8.0+-777BB4?logo=php&logoColor=white)
![MySQL](https://img.shields.io/badge/MySQL-5.7+-4479A1?logo=mysql&logoColor=white)
![Bootstrap](https://img.shields.io/badge/Bootstrap-5.3-7952B3?logo=bootstrap&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

## Features

### Real-Time Threat Detection
- **Failed Login Monitoring** — Tracks and flags failed authentication attempts
- **Brute-Force Detection** — Identifies rapid login attempts from the same IP
- **Account Lockout** — Automatically locks accounts after repeated failures
- **Unusual Frequency Detection** — Flags abnormal login rates
- **Suspicious Timing Analysis** — Detects off-hours login attempts
- **Repeated Username Attacks** — Identifies credential stuffing attempts
- **IP Blocking** — Automatic and manual IP blocking with expiration

### Dashboard & Visualization
- Live dashboard with AJAX polling (5-second intervals)
- Chart.js visualizations: login trends, attack categories, severity distribution, hourly activity, top IPs
- Real-time alert panel with severity indicators
- System health monitoring
- Animated statistics cards

### Security
- CSRF protection on all forms
- Bcrypt password hashing (cost 12)
- PDO prepared statements (SQL injection prevention)
- XSS prevention with output escaping
- Secure session management with regeneration
- Rate limiting
- Role-based access control (Admin, Analyst, Viewer)
- Input validation and sanitization

## Technology Stack

| Layer    | Technology                          |
|----------|-------------------------------------|
| Frontend | HTML5, CSS3, JavaScript, Bootstrap 5 |
| Charts   | Chart.js 4                          |
| Backend  | PHP 8 (no frameworks)               |
| Database | MySQL / MariaDB                     |
| Server   | Apache (XAMPP compatible)            |
| Updates  | AJAX polling                        |

## Project Structure

```
/ids-system
├── /api                    # REST API endpoints
│   ├── alerts.php          # Alert CRUD + detection trigger
│   ├── logs.php            # Login log queries
│   ├── statistics.php      # Dashboard stats + chart data
│   └── failed_attempts.php # Failed attempts + IP blocking
├── /admin                  # Admin pages
│   ├── dashboard.php       # Main dashboard
│   ├── reports.php         # Filtered reports + blocked IPs
│   └── users.php           # User management (admin only)
├── /assets
│   ├── /css/style.css      # Custom dark theme styles
│   ├── /js/ids.js          # AJAX polling, Chart.js, UI logic
│   └── /images
├── /config
│   ├── database.php        # DB connection + app settings
│   └── schema.sql          # Full database schema
├── /includes
│   ├── auth.php            # Authentication logic
│   ├── session.php         # Session & CSRF management
│   ├── functions.php       # Utility functions
│   └── detection_engine.php # Threat detection algorithms
├── /templates
│   ├── header.php          # HTML head + top navbar
│   ├── sidebar.php         # Sidebar navigation
│   └── footer.php          # Scripts + closing tags
├── /logs                   # Auth log directory
├── index.php               # Entry point (redirect)
├── login.php               # Login page
├── logout.php              # Logout handler
├── setup.php               # Database setup + sample data
└── README.md
```

## Installation

### Prerequisites
- PHP 8.0 or higher
- MySQL 5.7+ or MariaDB 10.3+
- Apache with `mod_rewrite` (or XAMPP/WAMP/MAMP)

### Steps

1. **Clone or copy** the project into your web server directory:
   ```bash
   # For XAMPP
   cp -r ids-system /path/to/xampp/htdocs/

   # Or clone
   git clone <repo-url> /path/to/htdocs/ids-system
   ```

2. **Configure the database** connection in `config/database.php` or via environment variables:
   ```bash
   export IDS_DB_HOST=localhost
   export IDS_DB_NAME=ids_system
   export IDS_DB_USER=root
   export IDS_DB_PASS=
   export IDS_BASE_URL=/ids-system
   ```

3. **Run the setup script** (creates database, tables, admin user, and sample data):
   ```bash
   # Via CLI
   php setup.php

   # Or via browser
   http://localhost/ids-system/setup.php
   ```

4. **Login** with default credentials:
   - **Username:** `admin`
   - **Password:** `Admin@123`

5. **Change the default password** immediately after first login.

## Usage

### Dashboard
Access the main dashboard at `/admin/dashboard.php` to see:
- Real-time statistics (failed logins, blocked IPs, active alerts)
- Interactive charts (login trends, attack categories, severity distribution)
- Active alert table with resolve actions
- Flagged failed login attempts with IP blocking
- Recent login activity log

### Detection Engine
Click **Run Detection** in the sidebar or use the API:
```bash
curl -X POST http://localhost/ids-system/api/alerts.php \
  -H "Content-Type: application/json" \
  -d '{"action": "run_detection"}'
```

The detection engine analyzes:
- Brute-force patterns (10+ failures from same IP within 5 minutes)
- Unusual login frequency (20+ attempts per minute)
- Repeated username attacks (same username from 3+ IPs)
- Suspicious timing (off-hours activity 2-5 AM)

### API Endpoints

| Endpoint                  | Method | Description                    |
|---------------------------|--------|--------------------------------|
| `/api/statistics.php`     | GET    | Dashboard stats & chart data   |
| `/api/alerts.php`         | GET    | List alerts (filterable)       |
| `/api/alerts.php`         | POST   | Resolve alert / run detection  |
| `/api/logs.php`           | GET    | Login log history              |
| `/api/failed_attempts.php`| GET    | Failed attempt records         |
| `/api/failed_attempts.php`| POST   | Block/unblock IP addresses     |

### User Roles

| Role    | Permissions                                    |
|---------|------------------------------------------------|
| Admin   | Full access: users, alerts, blocking, reports  |
| Analyst | View dashboard, resolve alerts, block IPs      |
| Viewer  | View-only access to dashboard and reports      |

## Configuration

Key settings in `config/database.php`:

| Setting                          | Default | Description                              |
|----------------------------------|---------|------------------------------------------|
| `MAX_LOGIN_ATTEMPTS`             | 5       | Attempts before account lockout          |
| `LOCKOUT_DURATION`               | 900     | Lockout duration in seconds              |
| `BRUTE_FORCE_WINDOW`             | 300     | Detection window in seconds              |
| `BRUTE_FORCE_THRESHOLD`          | 10      | Attempts to trigger brute-force alert    |
| `SUSPICIOUS_FREQUENCY_THRESHOLD` | 20      | Attempts/minute for frequency alert      |
| `RATE_LIMIT_MAX_REQUESTS`        | 60      | Max API requests per minute              |
| `POLLING_INTERVAL`               | 5000    | Dashboard refresh interval (ms)          |

## Database Schema

Six core tables:
- **users** — System users with RBAC
- **login_logs** — All login attempt records
- **failed_login_attempts** — Aggregated failed attempt tracking with threat levels
- **intrusion_alerts** — Detection engine alerts with severity
- **blocked_ips** — IP block list (temporary and permanent)
- **system_logs** — Application event log

## Security Considerations

- All database queries use PDO prepared statements
- Passwords hashed with bcrypt (cost factor 12)
- CSRF tokens on all state-changing forms
- Output escaped with `htmlspecialchars()` to prevent XSS
- Sessions use strict mode, HTTP-only cookies, and SameSite=Strict
- Rate limiting on login and API endpoints
- Automatic IP blocking on critical threat detection

## License

MIT License
