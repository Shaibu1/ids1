<?php
/**
 * Reports Page
 */

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/functions.php';
require_once __DIR__ . '/../includes/detection_engine.php';

requireAuth();

$pageTitle = 'Reports - ' . APP_NAME;
$pdo = getDBConnection();

// Get filter parameters
$dateFrom = $_GET['date_from'] ?? date('Y-m-d', strtotime('-7 days'));
$dateTo = $_GET['date_to'] ?? date('Y-m-d');
$filterType = $_GET['type'] ?? '';
$filterSeverity = $_GET['severity'] ?? '';

// Build query
$where = ["ia.created_at BETWEEN :from AND :to"];
$params = [':from' => $dateFrom . ' 00:00:00', ':to' => $dateTo . ' 23:59:59'];

if ($filterType) {
    $where[] = "ia.alert_type = :type";
    $params[':type'] = $filterType;
}
if ($filterSeverity) {
    $where[] = "ia.severity = :severity";
    $params[':severity'] = $filterSeverity;
}

$whereClause = 'WHERE ' . implode(' AND ', $where);

$stmt = $pdo->prepare("
    SELECT ia.*, u.username as resolved_by_username
    FROM intrusion_alerts ia
    LEFT JOIN users u ON ia.resolved_by = u.id
    {$whereClause}
    ORDER BY ia.created_at DESC
    LIMIT 200
");
foreach ($params as $key => $val) {
    $stmt->bindValue($key, $val);
}
$stmt->execute();
$alerts = $stmt->fetchAll();

// Summary stats for the period
$summaryStmt = $pdo->prepare("
    SELECT
        COUNT(*) as total,
        SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) as critical,
        SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) as high,
        SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END) as medium,
        SUM(CASE WHEN severity = 'low' THEN 1 ELSE 0 END) as low,
        SUM(CASE WHEN is_resolved = 1 THEN 1 ELSE 0 END) as resolved
    FROM intrusion_alerts ia
    {$whereClause}
");
foreach ($params as $key => $val) {
    $summaryStmt->bindValue($key, $val);
}
$summaryStmt->execute();
$summary = $summaryStmt->fetch();

// Blocked IPs
$blockedStmt = $pdo->query("
    SELECT bi.*, u.username as blocked_by_username
    FROM blocked_ips bi
    LEFT JOIN users u ON bi.blocked_by = u.id
    ORDER BY bi.created_at DESC
");
$blockedIPs = $blockedStmt->fetchAll();

include __DIR__ . '/../templates/header.php';
?>

<div class="d-flex justify-content-between align-items-center mb-4">
    <div>
        <h4 class="mb-1 fw-bold"><i class="bi bi-file-earmark-bar-graph me-2"></i>Reports</h4>
        <p class="text-muted mb-0 small">Intrusion detection reports and analytics</p>
    </div>
</div>

<!-- Filters -->
<div class="panel mb-4">
    <div class="panel-body">
        <form method="GET" class="row g-3 align-items-end">
            <div class="col-md-2">
                <label class="form-label small text-muted">From</label>
                <input type="date" class="form-control form-control-sm bg-dark text-light border-secondary" name="date_from" value="<?= e($dateFrom) ?>">
            </div>
            <div class="col-md-2">
                <label class="form-label small text-muted">To</label>
                <input type="date" class="form-control form-control-sm bg-dark text-light border-secondary" name="date_to" value="<?= e($dateTo) ?>">
            </div>
            <div class="col-md-2">
                <label class="form-label small text-muted">Type</label>
                <select class="form-select form-select-sm bg-dark text-light border-secondary" name="type">
                    <option value="">All Types</option>
                    <option value="failed_login" <?= $filterType === 'failed_login' ? 'selected' : '' ?>>Failed Login</option>
                    <option value="brute_force" <?= $filterType === 'brute_force' ? 'selected' : '' ?>>Brute Force</option>
                    <option value="account_lockout" <?= $filterType === 'account_lockout' ? 'selected' : '' ?>>Account Lockout</option>
                    <option value="unusual_frequency" <?= $filterType === 'unusual_frequency' ? 'selected' : '' ?>>Unusual Frequency</option>
                    <option value="repeated_username" <?= $filterType === 'repeated_username' ? 'selected' : '' ?>>Repeated Username</option>
                    <option value="suspicious_timing" <?= $filterType === 'suspicious_timing' ? 'selected' : '' ?>>Suspicious Timing</option>
                </select>
            </div>
            <div class="col-md-2">
                <label class="form-label small text-muted">Severity</label>
                <select class="form-select form-select-sm bg-dark text-light border-secondary" name="severity">
                    <option value="">All</option>
                    <option value="critical" <?= $filterSeverity === 'critical' ? 'selected' : '' ?>>Critical</option>
                    <option value="high" <?= $filterSeverity === 'high' ? 'selected' : '' ?>>High</option>
                    <option value="medium" <?= $filterSeverity === 'medium' ? 'selected' : '' ?>>Medium</option>
                    <option value="low" <?= $filterSeverity === 'low' ? 'selected' : '' ?>>Low</option>
                </select>
            </div>
            <div class="col-md-2">
                <button type="submit" class="btn btn-primary btn-sm w-100">
                    <i class="bi bi-funnel me-1"></i> Filter
                </button>
            </div>
        </form>
    </div>
</div>

<!-- Summary Cards -->
<div class="row g-3 mb-4">
    <div class="col-md-2">
        <div class="stat-card primary">
            <div class="stat-value text-primary"><?= number_format($summary['total'] ?? 0) ?></div>
            <div class="stat-label">Total Alerts</div>
        </div>
    </div>
    <div class="col-md-2">
        <div class="stat-card danger">
            <div class="stat-value text-danger"><?= number_format($summary['critical'] ?? 0) ?></div>
            <div class="stat-label">Critical</div>
        </div>
    </div>
    <div class="col-md-2">
        <div class="stat-card warning">
            <div class="stat-value text-warning"><?= number_format($summary['high'] ?? 0) ?></div>
            <div class="stat-label">High</div>
        </div>
    </div>
    <div class="col-md-2">
        <div class="stat-card info">
            <div class="stat-value text-info"><?= number_format($summary['medium'] ?? 0) ?></div>
            <div class="stat-label">Medium</div>
        </div>
    </div>
    <div class="col-md-2">
        <div class="stat-card">
            <div class="stat-value"><?= number_format($summary['low'] ?? 0) ?></div>
            <div class="stat-label">Low</div>
        </div>
    </div>
    <div class="col-md-2">
        <div class="stat-card success">
            <div class="stat-value text-success"><?= number_format($summary['resolved'] ?? 0) ?></div>
            <div class="stat-label">Resolved</div>
        </div>
    </div>
</div>

<!-- Alerts Table -->
<div class="panel mb-4">
    <div class="panel-header">
        <h5><i class="bi bi-table me-2"></i>Alert Details (<?= count($alerts) ?> records)</h5>
    </div>
    <div class="panel-body p-0">
        <div class="table-responsive">
            <table class="table table-dark table-hover alert-table mb-0">
                <thead>
                    <tr>
                        <th>#</th>
                        <th>Severity</th>
                        <th>Type</th>
                        <th>IP Address</th>
                        <th>Username</th>
                        <th>Description</th>
                        <th>Status</th>
                        <th>Created</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($alerts)): ?>
                        <tr><td colspan="8" class="text-center text-muted py-4">No alerts found for the selected period.</td></tr>
                    <?php else: ?>
                        <?php foreach ($alerts as $alert): ?>
                        <tr>
                            <td><?= $alert['id'] ?></td>
                            <td>
                                <span class="severity-indicator severity-<?= e($alert['severity']) ?>"></span>
                                <span class="badge <?= severityBadgeClass($alert['severity']) ?>"><?= e($alert['severity']) ?></span>
                            </td>
                            <td><?= e(alertTypeLabel($alert['alert_type'])) ?></td>
                            <td><code><?= e($alert['ip_address']) ?></code></td>
                            <td><?= e($alert['username'] ?? '-') ?></td>
                            <td class="text-truncate" style="max-width:300px;" title="<?= e($alert['description']) ?>">
                                <?= e($alert['description']) ?>
                            </td>
                            <td>
                                <?php if ($alert['is_resolved']): ?>
                                    <span class="badge bg-success">Resolved</span>
                                <?php else: ?>
                                    <span class="badge bg-danger">Active</span>
                                <?php endif; ?>
                            </td>
                            <td><small><?= e(formatDateTime($alert['created_at'])) ?></small></td>
                        </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>

<!-- Blocked IPs Section -->
<div class="panel mb-4" id="blocked">
    <div class="panel-header">
        <h5><i class="bi bi-slash-circle me-2 text-warning"></i>Blocked IP Addresses</h5>
    </div>
    <div class="panel-body p-0">
        <div class="table-responsive">
            <table class="table table-dark table-hover alert-table mb-0">
                <thead>
                    <tr>
                        <th>IP Address</th>
                        <th>Reason</th>
                        <th>Blocked By</th>
                        <th>Type</th>
                        <th>Expires</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($blockedIPs)): ?>
                        <tr><td colspan="6" class="text-center text-muted py-4">No blocked IPs.</td></tr>
                    <?php else: ?>
                        <?php foreach ($blockedIPs as $blocked): ?>
                        <tr>
                            <td><code><?= e($blocked['ip_address']) ?></code></td>
                            <td><?= e($blocked['reason']) ?></td>
                            <td><?= e($blocked['blocked_by_username'] ?? 'System') ?></td>
                            <td>
                                <?php if ($blocked['is_permanent']): ?>
                                    <span class="badge bg-danger">Permanent</span>
                                <?php else: ?>
                                    <span class="badge bg-warning text-dark">Temporary</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <?= $blocked['expires_at'] ? e(formatDateTime($blocked['expires_at'])) : 'Never' ?>
                            </td>
                            <td>
                                <?php if (hasRole('admin', 'analyst')): ?>
                                <button class="btn btn-sm btn-outline-success" onclick="IDS.unblockIP('<?= e($blocked['ip_address']) ?>')">
                                    <i class="bi bi-unlock"></i> Unblock
                                </button>
                                <?php endif; ?>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>

<?php include __DIR__ . '/../templates/footer.php'; ?>
