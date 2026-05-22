<?php
/**
 * Login Logs API Endpoint
 */

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/functions.php';

header('Content-Type: application/json; charset=utf-8');

if (!isLoggedIn()) {
    jsonResponse(['error' => 'Unauthorized'], 401);
}

$method = $_SERVER['REQUEST_METHOD'];

if ($method === 'GET') {
    $pdo = getDBConnection();
    $limit = min((int)($_GET['limit'] ?? 50), 200);
    $offset = max((int)($_GET['offset'] ?? 0), 0);
    $status = $_GET['status'] ?? null;
    $ip = $_GET['ip'] ?? null;

    $where = [];
    $params = [];

    if ($status && in_array($status, ['success', 'failed'])) {
        $where[] = "status = :status";
        $params[':status'] = $status;
    }
    if ($ip) {
        $where[] = "ip_address = :ip";
        $params[':ip'] = $ip;
    }

    $whereClause = $where ? 'WHERE ' . implode(' AND ', $where) : '';

    $stmt = $pdo->prepare("
        SELECT * FROM login_logs
        {$whereClause}
        ORDER BY attempted_at DESC
        LIMIT :limit OFFSET :offset
    ");
    foreach ($params as $key => $val) {
        $stmt->bindValue($key, $val);
    }
    $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
    $stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
    $stmt->execute();

    $logs = $stmt->fetchAll();

    $countStmt = $pdo->prepare("SELECT COUNT(*) as total FROM login_logs {$whereClause}");
    foreach ($params as $key => $val) {
        $countStmt->bindValue($key, $val);
    }
    $countStmt->execute();
    $total = (int)$countStmt->fetch()['total'];

    jsonResponse([
        'data'   => $logs,
        'total'  => $total,
        'limit'  => $limit,
        'offset' => $offset,
    ]);
}

jsonResponse(['error' => 'Method not allowed'], 405);
