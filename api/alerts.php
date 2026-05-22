<?php
/**
 * Alerts API Endpoint
 * GET  /api/alerts.php           - List recent alerts
 * GET  /api/alerts.php?id=N      - Get single alert
 * POST /api/alerts.php           - Resolve an alert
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
    $pdo = getDBConnection();

    if (isset($_GET['id'])) {
        $stmt = $pdo->prepare("
            SELECT ia.*, u.username as resolved_by_username
            FROM intrusion_alerts ia
            LEFT JOIN users u ON ia.resolved_by = u.id
            WHERE ia.id = :id
        ");
        $stmt->execute([':id' => (int)$_GET['id']]);
        $alert = $stmt->fetch();

        if (!$alert) {
            jsonResponse(['error' => 'Alert not found'], 404);
        }
        jsonResponse(['data' => $alert]);
    }

    // List alerts
    $limit = min((int)($_GET['limit'] ?? 20), 100);
    $offset = max((int)($_GET['offset'] ?? 0), 0);
    $severity = $_GET['severity'] ?? null;
    $type = $_GET['type'] ?? null;
    $resolved = isset($_GET['resolved']) ? (int)$_GET['resolved'] : null;

    $where = [];
    $params = [];

    if ($severity) {
        $where[] = "ia.severity = :severity";
        $params[':severity'] = $severity;
    }
    if ($type) {
        $where[] = "ia.alert_type = :type";
        $params[':type'] = $type;
    }
    if ($resolved !== null) {
        $where[] = "ia.is_resolved = :resolved";
        $params[':resolved'] = $resolved;
    }

    $whereClause = $where ? 'WHERE ' . implode(' AND ', $where) : '';

    $stmt = $pdo->prepare("
        SELECT ia.*, u.username as resolved_by_username
        FROM intrusion_alerts ia
        LEFT JOIN users u ON ia.resolved_by = u.id
        {$whereClause}
        ORDER BY ia.created_at DESC
        LIMIT :limit OFFSET :offset
    ");
    foreach ($params as $key => $val) {
        $stmt->bindValue($key, $val);
    }
    $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
    $stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
    $stmt->execute();

    $alerts = $stmt->fetchAll();

    // Get total count
    $countStmt = $pdo->prepare("SELECT COUNT(*) as total FROM intrusion_alerts ia {$whereClause}");
    foreach ($params as $key => $val) {
        $countStmt->bindValue($key, $val);
    }
    $countStmt->execute();
    $total = (int)$countStmt->fetch()['total'];

    jsonResponse([
        'data'   => $alerts,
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

    if ($action === 'resolve') {
        $alertId = (int)($input['alert_id'] ?? 0);
        if (!$alertId) {
            jsonResponse(['error' => 'Alert ID required'], 400);
        }

        $resolved = resolveAlert($alertId, getCurrentUserId());
        jsonResponse([
            'success' => $resolved,
            'message' => $resolved ? 'Alert resolved.' : 'Alert not found or already resolved.',
        ]);
    }

    if ($action === 'run_detection') {
        $results = runDetectionEngine();
        jsonResponse(['success' => true, 'results' => $results]);
    }

    jsonResponse(['error' => 'Invalid action'], 400);
}

jsonResponse(['error' => 'Method not allowed'], 405);
