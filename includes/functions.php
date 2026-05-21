<?php
/**
 * Utility Functions
 */

require_once __DIR__ . '/../config/database.php';

/**
 * Sanitize output to prevent XSS
 */
function e(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
}

/**
 * Get client IP address
 */
function getClientIP(): string
{
    $headers = ['HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_CLIENT_IP', 'REMOTE_ADDR'];
    foreach ($headers as $header) {
        if (!empty($_SERVER[$header])) {
            $ips = explode(',', $_SERVER[$header]);
            $ip = trim($ips[0]);
            if (filter_var($ip, FILTER_VALIDATE_IP)) {
                return $ip;
            }
        }
    }
    return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

/**
 * Log system event
 */
function logSystemEvent(string $level, string $category, string $message, ?array $context = null): void
{
    try {
        $pdo = getDBConnection();
        $stmt = $pdo->prepare("
            INSERT INTO system_logs (log_level, category, message, context, ip_address, user_id)
            VALUES (:level, :category, :message, :context, :ip, :user_id)
        ");
        $stmt->execute([
            ':level'    => $level,
            ':category' => $category,
            ':message'  => $message,
            ':context'  => $context ? json_encode($context) : null,
            ':ip'       => getClientIP(),
            ':user_id'  => getCurrentUserId(),
        ]);
    } catch (PDOException $e) {
        error_log("Failed to log system event: " . $e->getMessage());
    }
}

/**
 * Check if an IP is blocked
 */
function isIPBlocked(string $ip): bool
{
    try {
        $pdo = getDBConnection();
        $stmt = $pdo->prepare("
            SELECT id FROM blocked_ips
            WHERE ip_address = :ip
              AND (is_permanent = 1 OR expires_at > NOW())
        ");
        $stmt->execute([':ip' => $ip]);
        return $stmt->fetch() !== false;
    } catch (PDOException $e) {
        error_log("IP block check failed: " . $e->getMessage());
        return false;
    }
}

/**
 * Block an IP address
 */
function blockIP(string $ip, string $reason, bool $permanent = false, int $durationMinutes = 60, ?int $blockedBy = null): bool
{
    try {
        $pdo = getDBConnection();
        $expiresAt = $permanent ? null : date('Y-m-d H:i:s', strtotime("+{$durationMinutes} minutes"));

        $stmt = $pdo->prepare("
            INSERT INTO blocked_ips (ip_address, reason, blocked_by, is_permanent, expires_at)
            VALUES (:ip, :reason, :blocked_by, :permanent, :expires)
            ON DUPLICATE KEY UPDATE
                reason = VALUES(reason),
                is_permanent = VALUES(is_permanent),
                expires_at = VALUES(expires_at)
        ");
        $stmt->execute([
            ':ip'         => $ip,
            ':reason'     => $reason,
            ':blocked_by' => $blockedBy,
            ':permanent'  => $permanent ? 1 : 0,
            ':expires'    => $expiresAt,
        ]);

        logSystemEvent('warning', 'ip_block', "IP {$ip} blocked: {$reason}");
        return true;
    } catch (PDOException $e) {
        error_log("Failed to block IP: " . $e->getMessage());
        return false;
    }
}

/**
 * Unblock an IP address
 */
function unblockIP(string $ip): bool
{
    try {
        $pdo = getDBConnection();
        $stmt = $pdo->prepare("DELETE FROM blocked_ips WHERE ip_address = :ip");
        $stmt->execute([':ip' => $ip]);
        logSystemEvent('info', 'ip_unblock', "IP {$ip} unblocked");
        return $stmt->rowCount() > 0;
    } catch (PDOException $e) {
        error_log("Failed to unblock IP: " . $e->getMessage());
        return false;
    }
}

/**
 * Rate limiting check
 */
function isRateLimited(string $ip): bool
{
    try {
        $pdo = getDBConnection();
        $window = defined('RATE_LIMIT_WINDOW') ? RATE_LIMIT_WINDOW : 60;
        $maxRequests = defined('RATE_LIMIT_MAX_REQUESTS') ? RATE_LIMIT_MAX_REQUESTS : 60;

        $stmt = $pdo->prepare("
            SELECT COUNT(*) as cnt FROM login_logs
            WHERE ip_address = :ip AND attempted_at > DATE_SUB(NOW(), INTERVAL :window SECOND)
        ");
        $stmt->execute([':ip' => $ip, ':window' => $window]);
        $result = $stmt->fetch();

        return ($result['cnt'] ?? 0) >= $maxRequests;
    } catch (PDOException $e) {
        error_log("Rate limit check failed: " . $e->getMessage());
        return false;
    }
}

/**
 * Format datetime for display
 */
function formatDateTime(string $datetime): string
{
    return date('M j, Y g:i A', strtotime($datetime));
}

/**
 * Format relative time
 */
function timeAgo(string $datetime): string
{
    $diff = time() - strtotime($datetime);

    if ($diff < 60) return $diff . 's ago';
    if ($diff < 3600) return floor($diff / 60) . 'm ago';
    if ($diff < 86400) return floor($diff / 3600) . 'h ago';
    if ($diff < 604800) return floor($diff / 86400) . 'd ago';

    return formatDateTime($datetime);
}

/**
 * Get severity badge class
 */
function severityBadgeClass(string $severity): string
{
    return match ($severity) {
        'critical' => 'bg-danger',
        'high'     => 'bg-warning text-dark',
        'medium'   => 'bg-info text-dark',
        'low'      => 'bg-secondary',
        default    => 'bg-light text-dark',
    };
}

/**
 * Get alert type label
 */
function alertTypeLabel(string $type): string
{
    return match ($type) {
        'failed_login'       => 'Failed Login',
        'brute_force'        => 'Brute Force',
        'account_lockout'    => 'Account Lockout',
        'suspicious_ip'      => 'Suspicious IP',
        'unusual_frequency'  => 'Unusual Frequency',
        'repeated_username'  => 'Repeated Username',
        'suspicious_timing'  => 'Suspicious Timing',
        default              => ucfirst(str_replace('_', ' ', $type)),
    };
}

/**
 * Send JSON response
 */
function jsonResponse(array $data, int $statusCode = 200): void
{
    http_response_code($statusCode);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

/**
 * Validate required fields
 */
function validateRequired(array $fields, array $data): array
{
    $errors = [];
    foreach ($fields as $field) {
        if (!isset($data[$field]) || trim($data[$field]) === '') {
            $errors[] = ucfirst(str_replace('_', ' ', $field)) . ' is required.';
        }
    }
    return $errors;
}

/**
 * Get dashboard statistics
 */
function getDashboardStats(): array
{
    $pdo = getDBConnection();

    $stats = [];

    // Total failed login attempts
    $stmt = $pdo->query("SELECT COUNT(*) as cnt FROM login_logs WHERE status = 'failed'");
    $stats['total_failed'] = (int)$stmt->fetch()['cnt'];

    // Total successful logins
    $stmt = $pdo->query("SELECT COUNT(*) as cnt FROM login_logs WHERE status = 'success'");
    $stats['total_success'] = (int)$stmt->fetch()['cnt'];

    // Flagged failed attempts
    $stmt = $pdo->query("SELECT COUNT(*) as cnt FROM failed_login_attempts WHERE is_flagged = 1");
    $stats['flagged_attempts'] = (int)$stmt->fetch()['cnt'];

    // Suspicious IPs (blocked)
    $stmt = $pdo->query("SELECT COUNT(*) as cnt FROM blocked_ips WHERE is_permanent = 1 OR expires_at > NOW()");
    $stats['blocked_ips'] = (int)$stmt->fetch()['cnt'];

    // Active alerts (unresolved)
    $stmt = $pdo->query("SELECT COUNT(*) as cnt FROM intrusion_alerts WHERE is_resolved = 0");
    $stats['active_alerts'] = (int)$stmt->fetch()['cnt'];

    // Brute force alerts today
    $stmt = $pdo->query("
        SELECT COUNT(*) as cnt FROM intrusion_alerts
        WHERE alert_type = 'brute_force' AND DATE(created_at) = CURDATE()
    ");
    $stats['brute_force_today'] = (int)$stmt->fetch()['cnt'];

    // Critical alerts
    $stmt = $pdo->query("
        SELECT COUNT(*) as cnt FROM intrusion_alerts
        WHERE severity = 'critical' AND is_resolved = 0
    ");
    $stats['critical_alerts'] = (int)$stmt->fetch()['cnt'];

    // Failed logins today
    $stmt = $pdo->query("
        SELECT COUNT(*) as cnt FROM login_logs
        WHERE status = 'failed' AND DATE(attempted_at) = CURDATE()
    ");
    $stats['failed_today'] = (int)$stmt->fetch()['cnt'];

    // Unique IPs today
    $stmt = $pdo->query("
        SELECT COUNT(DISTINCT ip_address) as cnt FROM login_logs
        WHERE DATE(attempted_at) = CURDATE()
    ");
    $stats['unique_ips_today'] = (int)$stmt->fetch()['cnt'];

    return $stats;
}
