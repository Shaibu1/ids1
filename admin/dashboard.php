<?php
/**
 * Admin Dashboard
 */

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/functions.php';
require_once __DIR__ . '/../includes/detection_engine.php';

requireAuth();

$pageTitle = 'Dashboard - ' . APP_NAME;
$stats = getDashboardStats();
$health = getSystemHealth();

include __DIR__ . '/../templates/header.php';
?>

<!-- Page Title -->
<div class="d-flex justify-content-between align-items-center mb-4">
    <div>
        <h4 class="mb-1 fw-bold">
            <i class="bi bi-speedometer2 me-2"></i>Dashboard
        </h4>
        <p class="text-muted mb-0 small">Real-time intrusion monitoring and threat detection</p>
    </div>
    <div class="d-flex align-items-center gap-2">
        <span class="live-indicator">
            <span class="live-dot"></span> LIVE
        </span>
        <button class="btn btn-sm btn-outline-primary" onclick="runDetectionEngine()">
            <i class="bi bi-play-circle me-1"></i> Run Detection
        </button>
    </div>
</div>

<!-- Stats Cards Row 1 -->
<div class="row g-3 mb-4">
    <div class="col-xl-3 col-md-6">
        <div class="stat-card danger">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-value text-danger" id="statTotalFailed"><?= number_format($stats['total_failed']) ?></div>
                    <div class="stat-label">Failed Logins</div>
                </div>
                <div class="stat-icon bg-danger bg-opacity-10 text-danger">
                    <i class="bi bi-x-circle-fill"></i>
                </div>
            </div>
        </div>
    </div>
    <div class="col-xl-3 col-md-6">
        <div class="stat-card success">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-value text-success" id="statTotalSuccess"><?= number_format($stats['total_success']) ?></div>
                    <div class="stat-label">Successful Logins</div>
                </div>
                <div class="stat-icon bg-success bg-opacity-10 text-success">
                    <i class="bi bi-check-circle-fill"></i>
                </div>
            </div>
        </div>
    </div>
    <div class="col-xl-3 col-md-6">
        <div class="stat-card warning">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-value text-warning" id="statFlagged"><?= number_format($stats['flagged_attempts']) ?></div>
                    <div class="stat-label">Flagged Attempts</div>
                </div>
                <div class="stat-icon bg-warning bg-opacity-10 text-warning">
                    <i class="bi bi-flag-fill"></i>
                </div>
            </div>
        </div>
    </div>
    <div class="col-xl-3 col-md-6">
        <div class="stat-card info">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-value text-info" id="statBlockedIPs"><?= number_format($stats['blocked_ips']) ?></div>
                    <div class="stat-label">Blocked IPs</div>
                </div>
                <div class="stat-icon bg-info bg-opacity-10 text-info">
                    <i class="bi bi-slash-circle-fill"></i>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Stats Cards Row 2 -->
<div class="row g-3 mb-4">
    <div class="col-xl-3 col-md-6">
        <div class="stat-card danger">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-value text-danger" id="statActiveAlerts"><?= number_format($stats['active_alerts']) ?></div>
                    <div class="stat-label">Active Alerts</div>
                </div>
                <div class="stat-icon bg-danger bg-opacity-10 text-danger">
                    <i class="bi bi-exclamation-triangle-fill"></i>
                </div>
            </div>
        </div>
    </div>
    <div class="col-xl-3 col-md-6">
        <div class="stat-card primary">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-value text-primary" id="statBruteForce"><?= number_format($stats['brute_force_today']) ?></div>
                    <div class="stat-label">Brute Force Today</div>
                </div>
                <div class="stat-icon bg-primary bg-opacity-10 text-primary">
                    <i class="bi bi-hammer"></i>
                </div>
            </div>
        </div>
    </div>
    <div class="col-xl-3 col-md-6">
        <div class="stat-card danger">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-value text-danger" id="statCritical"><?= number_format($stats['critical_alerts']) ?></div>
                    <div class="stat-label">Critical Alerts</div>
                </div>
                <div class="stat-icon bg-danger bg-opacity-10 text-danger">
                    <i class="bi bi-radioactive"></i>
                </div>
            </div>
        </div>
    </div>
    <div class="col-xl-3 col-md-6">
        <div class="stat-card info">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-value text-info" id="statUniqueIPs"><?= number_format($stats['unique_ips_today']) ?></div>
                    <div class="stat-label">Unique IPs Today</div>
                </div>
                <div class="stat-icon bg-info bg-opacity-10 text-info">
                    <i class="bi bi-globe"></i>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Charts Row -->
<div class="row g-3 mb-4">
    <div class="col-lg-8">
        <div class="panel">
            <div class="panel-header">
                <h5><i class="bi bi-graph-up me-2"></i>Login Attempt Trends (7 Days)</h5>
                <span class="live-indicator"><span class="live-dot"></span> Live</span>
            </div>
            <div class="panel-body">
                <div class="chart-container">
                    <canvas id="loginTrendChart"></canvas>
                </div>
            </div>
        </div>
    </div>
    <div class="col-lg-4">
        <div class="panel">
            <div class="panel-header">
                <h5><i class="bi bi-pie-chart me-2"></i>Alert Categories</h5>
            </div>
            <div class="panel-body">
                <div class="chart-container">
                    <canvas id="alertTypeChart"></canvas>
                </div>
            </div>
        </div>
    </div>
</div>

<div class="row g-3 mb-4">
    <div class="col-lg-6">
        <div class="panel">
            <div class="panel-header">
                <h5><i class="bi bi-bar-chart me-2"></i>Top Suspicious IPs</h5>
            </div>
            <div class="panel-body">
                <div class="chart-container">
                    <canvas id="topIPsChart"></canvas>
                </div>
            </div>
        </div>
    </div>
    <div class="col-lg-3">
        <div class="panel">
            <div class="panel-header">
                <h5><i class="bi bi-bullseye me-2"></i>Severity</h5>
            </div>
            <div class="panel-body">
                <div class="chart-container">
                    <canvas id="severityChart"></canvas>
                </div>
            </div>
        </div>
    </div>
    <div class="col-lg-3">
        <div class="panel">
            <div class="panel-header">
                <h5><i class="bi bi-clock me-2"></i>Hourly Activity</h5>
            </div>
            <div class="panel-body">
                <div class="chart-container">
                    <canvas id="hourlyChart"></canvas>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Active Alerts Table -->
<div class="row g-3 mb-4" id="alerts">
    <div class="col-12">
        <div class="panel">
            <div class="panel-header">
                <h5>
                    <i class="bi bi-exclamation-triangle me-2 text-danger"></i>Active Alerts
                    <span class="badge bg-danger ms-2" id="statFailedToday"><?= $stats['failed_today'] ?></span>
                </h5>
                <span class="live-indicator"><span class="live-dot"></span> Real-time</span>
            </div>
            <div class="panel-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark table-hover alert-table mb-0">
                        <thead>
                            <tr>
                                <th>Severity</th>
                                <th>Type</th>
                                <th>IP Address</th>
                                <th>Description</th>
                                <th>Time</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody id="recentAlertsTable">
                            <tr><td colspan="6" class="text-center text-muted py-4">Loading...</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Flagged Failed Attempts & Recent Logs -->
<div class="row g-3 mb-4">
    <div class="col-lg-6" id="failed">
        <div class="panel">
            <div class="panel-header">
                <h5><i class="bi bi-flag-fill me-2 text-warning"></i>Flagged Failed Attempts</h5>
            </div>
            <div class="panel-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark table-hover alert-table mb-0">
                        <thead>
                            <tr>
                                <th>IP Address</th>
                                <th>Username</th>
                                <th>Attempts</th>
                                <th>Threat</th>
                                <th>Last Seen</th>
                            </tr>
                        </thead>
                        <tbody id="failedAttemptsTable">
                            <tr><td colspan="5" class="text-center text-muted py-4">Loading...</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
    <div class="col-lg-6">
        <div class="panel">
            <div class="panel-header">
                <h5><i class="bi bi-journal-text me-2"></i>Recent Login Activity</h5>
            </div>
            <div class="panel-body p-0">
                <div class="table-responsive">
                    <table class="table table-dark table-hover alert-table mb-0">
                        <thead>
                            <tr>
                                <th>Status</th>
                                <th>Username</th>
                                <th>IP</th>
                                <th>Reason</th>
                                <th>Time</th>
                            </tr>
                        </thead>
                        <tbody id="recentLogsTable">
                            <tr><td colspan="5" class="text-center text-muted py-4">Loading...</td></tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include __DIR__ . '/../templates/footer.php'; ?>
