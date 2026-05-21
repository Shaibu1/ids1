<?php
/**
 * Statistics API Endpoint
 */

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/functions.php';
require_once __DIR__ . '/../includes/detection_engine.php';

header('Content-Type: application/json; charset=utf-8');

if (!isLoggedIn()) {
    jsonResponse(['error' => 'Unauthorized'], 401);
}

$method = $_SERVER['REQUEST_METHOD'];

if ($method === 'GET') {
    $type = $_GET['type'] ?? 'dashboard';

    if ($type === 'dashboard') {
        $stats = getDashboardStats();
        $health = getSystemHealth();
        jsonResponse([
            'data' => [
                'stats'  => $stats,
                'health' => $health,
            ],
        ]);
    }

    if ($type === 'charts') {
        $chartData = getAlertStatistics();
        jsonResponse(['data' => $chartData]);
    }

    if ($type === 'blocked_ips') {
        $pdo = getDBConnection();
        $stmt = $pdo->query("
            SELECT bi.*, u.username as blocked_by_username
            FROM blocked_ips bi
            LEFT JOIN users u ON bi.blocked_by = u.id
            WHERE bi.is_permanent = 1 OR bi.expires_at > NOW()
            ORDER BY bi.created_at DESC
        ");
        jsonResponse(['data' => $stmt->fetchAll()]);
    }

    if ($type === 'top_ips') {
        $pdo = getDBConnection();
        $stmt = $pdo->query("
            SELECT ip_address, COUNT(*) as total_attempts,
                   SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed,
                   SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END) as success,
                   MAX(attempted_at) as last_seen
            FROM login_logs
            WHERE attempted_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
            GROUP BY ip_address
            ORDER BY failed DESC
            LIMIT 10
        ");
        jsonResponse(['data' => $stmt->fetchAll()]);
    }

    jsonResponse(['error' => 'Invalid type'], 400);
}

jsonResponse(['error' => 'Method not allowed'], 405);
