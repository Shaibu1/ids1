<?php
/**
 * Failed Login Attempts API Endpoint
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
    $flagged = isset($_GET['flagged']) ? (int)$_GET['flagged'] : null;
    $threat = $_GET['threat_level'] ?? null;

    $where = [];
    $params = [];

    if ($flagged !== null) {
        $where[] = "is_flagged = :flagged";
        $params[':flagged'] = $flagged;
    }
    if ($threat) {
        $where[] = "threat_level = :threat";
        $params[':threat'] = $threat;
    }

    $whereClause = $where ? 'WHERE ' . implode(' AND ', $where) : '';

    $stmt = $pdo->prepare("
        SELECT * FROM failed_login_attempts
        {$whereClause}
        ORDER BY last_attempt DESC
        LIMIT :limit OFFSET :offset
    ");
    foreach ($params as $key => $val) {
        $stmt->bindValue($key, $val);
    }
    $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
    $stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
    $stmt->execute();

    $attempts = $stmt->fetchAll();

    $countStmt = $pdo->prepare("SELECT COUNT(*) as total FROM failed_login_attempts {$whereClause}");
    foreach ($params as $key => $val) {
        $countStmt->bindValue($key, $val);
    }
    $countStmt->execute();
    $total = (int)$countStmt->fetch()['total'];

    jsonResponse([
        'data'   => $attempts,
        'total'  => $total,
        'limit'  => $limit,
        'offset' => $offset,
    ]);
}

if ($method === 'POST') {
    if (!hasRole('admin', 'analyst')) {
        jsonResponse(['error' => 'Insufficient permissions'], 403);
    }

    $input = json_decode(file_get_contents('php://input'), true) ?: $_POST;
    $action = $input['action'] ?? '';

    if ($action === 'block_ip') {
        $ip = filter_var($input['ip_address'] ?? '', FILTER_VALIDATE_IP);
        if (!$ip) {
            jsonResponse(['error' => 'Invalid IP address'], 400);
        }

        $reason = trim($input['reason'] ?? 'Manually blocked by admin');
        $permanent = (bool)($input['permanent'] ?? false);
        $duration = (int)($input['duration'] ?? 60);

        $result = blockIP($ip, $reason, $permanent, $duration, getCurrentUserId());
        jsonResponse([
            'success' => $result,
            'message' => $result ? "IP {$ip} has been blocked." : 'Failed to block IP.',
        ]);
    }

    if ($action === 'unblock_ip') {
        $ip = filter_var($input['ip_address'] ?? '', FILTER_VALIDATE_IP);
        if (!$ip) {
            jsonResponse(['error' => 'Invalid IP address'], 400);
        }

        $result = unblockIP($ip);
        jsonResponse([
            'success' => $result,
            'message' => $result ? "IP {$ip} has been unblocked." : 'IP not found in block list.',
        ]);
    }

    jsonResponse(['error' => 'Invalid action'], 400);
}

jsonResponse(['error' => 'Method not allowed'], 405);
