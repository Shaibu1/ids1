<?php
/**
 * Intrusion Detection Engine
 * PHP-based log processing and threat detection
 */

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/functions.php';

/**
 * Create an intrusion alert
 */
function createAlert(string $type, string $severity, string $ip, ?string $username, string $description, ?array $details = null): int
{
    $pdo = getDBConnection();
    $stmt = $pdo->prepare("
        INSERT INTO intrusion_alerts (alert_type, severity, ip_address, username, description, details)
        VALUES (:type, :severity, :ip, :username, :desc, :details)
    ");
    $stmt->execute([
        ':type'     => $type,
        ':severity' => $severity,
        ':ip'       => $ip,
        ':username' => $username,
        ':desc'     => $description,
        ':details'  => $details ? json_encode($details) : null,
    ]);

    $alertId = (int)$pdo->lastInsertId();
    logSystemEvent('warning', 'detection', "Alert #{$alertId}: {$description}", ['alert_type' => $type, 'severity' => $severity]);

    return $alertId;
}

/**
 * Run the full detection engine analysis
 */
function runDetectionEngine(): array
{
    $results = [
        'brute_force'       => detectBruteForce(),
        'unusual_frequency' => detectUnusualFrequency(),
        'repeated_username' => detectRepeatedUsernameAttacks(),
        'suspicious_timing' => detectSuspiciousTimingPatterns(),
        'failed_logins'     => flagFailedLoginAttempts(),
    ];

    return $results;
}

/**
 * Detect brute-force attacks
 * Looks for multiple failed attempts from the same IP within a time window
 */
function detectBruteForce(): array
{
    $pdo = getDBConnection();
    $window = defined('BRUTE_FORCE_WINDOW') ? BRUTE_FORCE_WINDOW : 300;
    $threshold = defined('BRUTE_FORCE_THRESHOLD') ? BRUTE_FORCE_THRESHOLD : 10;

    $stmt = $pdo->prepare("
        SELECT ip_address, COUNT(*) as attempt_count,
               GROUP_CONCAT(DISTINCT username ORDER BY username SEPARATOR ', ') as usernames,
               MIN(attempted_at) as first_attempt,
               MAX(attempted_at) as last_attempt
        FROM login_logs
        WHERE status = 'failed'
          AND attempted_at > DATE_SUB(NOW(), INTERVAL :window SECOND)
        GROUP BY ip_address
        HAVING attempt_count >= :threshold
    ");
    $stmt->execute([':window' => $window, ':threshold' => $threshold]);
    $attacks = $stmt->fetchAll();

    $detected = [];
    foreach ($attacks as $attack) {
        // Check if we already have a recent alert for this IP
        if (!hasRecentAlert($attack['ip_address'], 'brute_force', 600)) {
            $alertId = createAlert(
                'brute_force',
                $attack['attempt_count'] >= 50 ? SEVERITY_CRITICAL : ($attack['attempt_count'] >= 20 ? SEVERITY_HIGH : SEVERITY_MEDIUM),
                $attack['ip_address'],
                null,
                "Brute-force attack detected: {$attack['attempt_count']} failed attempts from IP {$attack['ip_address']}",
                [
                    'attempt_count' => $attack['attempt_count'],
                    'usernames'     => $attack['usernames'],
                    'first_attempt' => $attack['first_attempt'],
                    'last_attempt'  => $attack['last_attempt'],
                    'window'        => $window,
                ]
            );

            // Auto-block IP if critical
            if ($attack['attempt_count'] >= 50) {
                blockIP($attack['ip_address'], "Auto-blocked: Brute-force attack ({$attack['attempt_count']} attempts)", false, 120);
            }

            $detected[] = ['alert_id' => $alertId, 'ip' => $attack['ip_address'], 'attempts' => $attack['attempt_count']];
        }
    }

    return $detected;
}

/**
 * Detect unusual login frequency
 */
function detectUnusualFrequency(): array
{
    $pdo = getDBConnection();
    $threshold = defined('SUSPICIOUS_FREQUENCY_THRESHOLD') ? SUSPICIOUS_FREQUENCY_THRESHOLD : 20;

    // Check for high frequency within the last minute
    $stmt = $pdo->prepare("
        SELECT ip_address, COUNT(*) as attempt_count
        FROM login_logs
        WHERE attempted_at > DATE_SUB(NOW(), INTERVAL 1 MINUTE)
        GROUP BY ip_address
        HAVING attempt_count >= :threshold
    ");
    $stmt->execute([':threshold' => $threshold]);
    $results = $stmt->fetchAll();

    $detected = [];
    foreach ($results as $row) {
        if (!hasRecentAlert($row['ip_address'], 'unusual_frequency', 300)) {
            $alertId = createAlert(
                'unusual_frequency',
                SEVERITY_HIGH,
                $row['ip_address'],
                null,
                "Unusual login frequency detected: {$row['attempt_count']} attempts/minute from IP {$row['ip_address']}",
                ['attempts_per_minute' => $row['attempt_count']]
            );
            $detected[] = ['alert_id' => $alertId, 'ip' => $row['ip_address'], 'frequency' => $row['attempt_count']];
        }
    }

    return $detected;
}

/**
 * Detect repeated username attacks (credential stuffing)
 */
function detectRepeatedUsernameAttacks(): array
{
    $pdo = getDBConnection();

    $stmt = $pdo->query("
        SELECT username, COUNT(DISTINCT ip_address) as ip_count, COUNT(*) as attempt_count
        FROM login_logs
        WHERE status = 'failed'
          AND attempted_at > DATE_SUB(NOW(), INTERVAL 30 MINUTE)
        GROUP BY username
        HAVING ip_count >= 3 AND attempt_count >= 10
    ");
    $results = $stmt->fetchAll();

    $detected = [];
    foreach ($results as $row) {
        if (!hasRecentAlert('0.0.0.0', 'repeated_username', 600)) {
            $alertId = createAlert(
                'repeated_username',
                SEVERITY_HIGH,
                '0.0.0.0',
                $row['username'],
                "Repeated username attack on '{$row['username']}': {$row['attempt_count']} attempts from {$row['ip_count']} IPs",
                ['ip_count' => $row['ip_count'], 'attempt_count' => $row['attempt_count']]
            );
            $detected[] = ['alert_id' => $alertId, 'username' => $row['username'], 'attempts' => $row['attempt_count']];
        }
    }

    return $detected;
}

/**
 * Detect suspicious login timing patterns (off-hours activity)
 */
function detectSuspiciousTimingPatterns(): array
{
    $pdo = getDBConnection();

    // Detect logins between 2 AM and 5 AM (suspicious hours)
    $stmt = $pdo->query("
        SELECT ip_address, username, COUNT(*) as attempt_count
        FROM login_logs
        WHERE status = 'failed'
          AND HOUR(attempted_at) BETWEEN 2 AND 4
          AND attempted_at > DATE_SUB(NOW(), INTERVAL 24 HOUR)
        GROUP BY ip_address, username
        HAVING attempt_count >= 5
    ");
    $results = $stmt->fetchAll();

    $detected = [];
    foreach ($results as $row) {
        if (!hasRecentAlert($row['ip_address'], 'suspicious_timing', 3600)) {
            $alertId = createAlert(
                'suspicious_timing',
                SEVERITY_MEDIUM,
                $row['ip_address'],
                $row['username'],
                "Suspicious off-hours login activity: {$row['attempt_count']} attempts from {$row['ip_address']} during 2-5 AM",
                ['attempt_count' => $row['attempt_count'], 'time_range' => '2:00-5:00 AM']
            );
            $detected[] = ['alert_id' => $alertId, 'ip' => $row['ip_address']];
        }
    }

    return $detected;
}

/**
 * Flag failed login attempts that meet certain criteria
 */
function flagFailedLoginAttempts(): array
{
    $pdo = getDBConnection();

    // Flag unflagged attempts with 3+ failures
    $stmt = $pdo->query("
        UPDATE failed_login_attempts
        SET is_flagged = 1,
            threat_level = CASE
                WHEN attempt_count >= 20 THEN 'critical'
                WHEN attempt_count >= 10 THEN 'high'
                WHEN attempt_count >= 5  THEN 'medium'
                ELSE 'low'
            END
        WHERE is_flagged = 0 AND attempt_count >= 3
    ");
    $flagged = $stmt->rowCount();

    // Create alerts for newly high-threat entries
    $stmt = $pdo->query("
        SELECT fa.* FROM failed_login_attempts fa
        WHERE fa.is_flagged = 1
          AND fa.threat_level IN ('high', 'critical')
          AND fa.last_attempt > DATE_SUB(NOW(), INTERVAL 10 MINUTE)
          AND NOT EXISTS (
              SELECT 1 FROM intrusion_alerts ia
              WHERE ia.ip_address = fa.ip_address
                AND ia.alert_type = 'failed_login'
                AND ia.created_at > DATE_SUB(NOW(), INTERVAL 10 MINUTE)
          )
    ");
    $highThreats = $stmt->fetchAll();

    foreach ($highThreats as $threat) {
        createAlert(
            'failed_login',
            $threat['threat_level'],
            $threat['ip_address'],
            $threat['username'],
            "Flagged: {$threat['attempt_count']} failed login attempts from {$threat['ip_address']} for user '{$threat['username']}'",
            ['attempt_count' => $threat['attempt_count'], 'first_attempt' => $threat['first_attempt']]
        );
    }

    return ['flagged_count' => $flagged, 'high_threats' => count($highThreats)];
}

/**
 * Check if a recent alert exists
 */
function hasRecentAlert(string $ip, string $type, int $windowSeconds): bool
{
    $pdo = getDBConnection();
    $stmt = $pdo->prepare("
        SELECT id FROM intrusion_alerts
        WHERE ip_address = :ip AND alert_type = :type
          AND created_at > DATE_SUB(NOW(), INTERVAL :window SECOND)
        LIMIT 1
    ");
    $stmt->execute([':ip' => $ip, ':type' => $type, ':window' => $windowSeconds]);
    return $stmt->fetch() !== false;
}

/**
 * Resolve an alert
 */
function resolveAlert(int $alertId, int $userId): bool
{
    $pdo = getDBConnection();
    $stmt = $pdo->prepare("
        UPDATE intrusion_alerts
        SET is_resolved = 1, resolved_by = :user_id, resolved_at = NOW()
        WHERE id = :id AND is_resolved = 0
    ");
    $stmt->execute([':user_id' => $userId, ':id' => $alertId]);
    return $stmt->rowCount() > 0;
}

/**
 * Get recent alerts for dashboard
 */
function getRecentAlerts(int $limit = 20): array
{
    $pdo = getDBConnection();
    $stmt = $pdo->prepare("
        SELECT ia.*, u.username as resolved_by_username
        FROM intrusion_alerts ia
        LEFT JOIN users u ON ia.resolved_by = u.id
        ORDER BY ia.created_at DESC
        LIMIT :limit
    ");
    $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
    $stmt->execute();
    return $stmt->fetchAll();
}

/**
 * Get alert statistics for charts
 */
function getAlertStatistics(): array
{
    $pdo = getDBConnection();

    // Alerts by type
    $stmt = $pdo->query("
        SELECT alert_type, COUNT(*) as count
        FROM intrusion_alerts
        WHERE created_at > DATE_SUB(NOW(), INTERVAL 30 DAY)
        GROUP BY alert_type ORDER BY count DESC
    ");
    $byType = $stmt->fetchAll();

    // Alerts by severity
    $stmt = $pdo->query("
        SELECT severity, COUNT(*) as count
        FROM intrusion_alerts
        WHERE created_at > DATE_SUB(NOW(), INTERVAL 30 DAY)
        GROUP BY severity ORDER BY FIELD(severity, 'critical', 'high', 'medium', 'low')
    ");
    $bySeverity = $stmt->fetchAll();

    // Daily trend (last 7 days)
    $stmt = $pdo->query("
        SELECT DATE(created_at) as date, COUNT(*) as count
        FROM intrusion_alerts
        WHERE created_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
        GROUP BY DATE(created_at) ORDER BY date
    ");
    $dailyTrend = $stmt->fetchAll();

    // Login attempts trend (last 7 days)
    $stmt = $pdo->query("
        SELECT DATE(attempted_at) as date,
               SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed,
               SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END) as success
        FROM login_logs
        WHERE attempted_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
        GROUP BY DATE(attempted_at) ORDER BY date
    ");
    $loginTrend = $stmt->fetchAll();

    // Top suspicious IPs
    $stmt = $pdo->query("
        SELECT ip_address, COUNT(*) as alert_count,
               MAX(severity) as max_severity
        FROM intrusion_alerts
        WHERE created_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
        GROUP BY ip_address
        ORDER BY alert_count DESC LIMIT 10
    ");
    $topIPs = $stmt->fetchAll();

    // Hourly distribution
    $stmt = $pdo->query("
        SELECT HOUR(attempted_at) as hour, COUNT(*) as count
        FROM login_logs
        WHERE status = 'failed' AND attempted_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
        GROUP BY HOUR(attempted_at) ORDER BY hour
    ");
    $hourlyDist = $stmt->fetchAll();

    return [
        'by_type'     => $byType,
        'by_severity' => $bySeverity,
        'daily_trend' => $dailyTrend,
        'login_trend' => $loginTrend,
        'top_ips'     => $topIPs,
        'hourly_dist' => $hourlyDist,
    ];
}

/**
 * Parse and analyze auth.log file
 */
function analyzeAuthLog(string $logFile = null): array
{
    if ($logFile === null) {
        $logFile = __DIR__ . '/../logs/auth.log';
    }

    if (!file_exists($logFile)) {
        return ['analyzed' => 0, 'alerts' => 0, 'error' => 'Log file not found'];
    }

    $lines = file($logFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if ($lines === false) {
        return ['analyzed' => 0, 'alerts' => 0, 'error' => 'Cannot read log file'];
    }

    $analyzed = 0;
    $alertsCreated = 0;
    $failedByIP = [];

    foreach ($lines as $line) {
        $analyzed++;

        // Parse common auth.log formats
        // Format: timestamp ip username status [reason]
        if (preg_match('/^(\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2})\s+([\d.]+)\s+(\S+)\s+(success|failed)(?:\s+(.*))?$/i', $line, $matches)) {
            $timestamp = $matches[1];
            $ip = $matches[2];
            $username = $matches[3];
            $status = strtolower($matches[4]);
            $reason = $matches[5] ?? null;

            if ($status === 'failed') {
                $failedByIP[$ip] = ($failedByIP[$ip] ?? 0) + 1;

                // Log to database
                logLoginAttempt(null, $username, $ip, 'failed', $reason ?: 'From auth.log');
                trackFailedAttempt($ip, $username);
            }
        }

        // Parse sshd-style log format
        if (preg_match('/Failed password for (?:invalid user )?(\S+) from ([\d.]+)/', $line, $matches)) {
            $username = $matches[1];
            $ip = $matches[2];
            $failedByIP[$ip] = ($failedByIP[$ip] ?? 0) + 1;

            logLoginAttempt(null, $username, $ip, 'failed', 'SSH failed password');
            trackFailedAttempt($ip, $username);
        }
    }

    // Run detection after analysis
    $detectionResults = runDetectionEngine();

    foreach ($detectionResults as $results) {
        if (is_array($results)) {
            $alertsCreated += is_array($results) ? count($results) : 0;
        }
    }

    return [
        'analyzed'     => $analyzed,
        'alerts'       => $alertsCreated,
        'failed_by_ip' => $failedByIP,
    ];
}

/**
 * Get system health indicators
 */
function getSystemHealth(): array
{
    $pdo = getDBConnection();

    // Check detection engine last run
    $stmt = $pdo->query("
        SELECT MAX(created_at) as last_alert FROM intrusion_alerts
    ");
    $lastAlert = $stmt->fetch()['last_alert'];

    // Count recent errors
    $stmt = $pdo->query("
        SELECT COUNT(*) as cnt FROM system_logs
        WHERE log_level IN ('error', 'critical')
          AND created_at > DATE_SUB(NOW(), INTERVAL 1 HOUR)
    ");
    $recentErrors = (int)$stmt->fetch()['cnt'];

    // Active blocks
    $stmt = $pdo->query("
        SELECT COUNT(*) as cnt FROM blocked_ips
        WHERE is_permanent = 1 OR expires_at > NOW()
    ");
    $activeBlocks = (int)$stmt->fetch()['cnt'];

    // Determine overall health
    $status = 'healthy';
    if ($recentErrors >= 10) $status = 'critical';
    elseif ($recentErrors >= 5) $status = 'warning';

    return [
        'status'        => $status,
        'last_alert'    => $lastAlert,
        'recent_errors' => $recentErrors,
        'active_blocks' => $activeBlocks,
        'uptime'        => 'Running',
    ];
}
