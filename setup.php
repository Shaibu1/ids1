<?php
/**
 * IDS System Setup Script
 * Run this once to initialize the database and create the admin user.
 *
 * Usage: php setup.php
 *    or: access via browser at /ids-system/setup.php
 */

$isCLI = php_sapi_name() === 'cli';

// Load config (without connecting yet)
define('DB_HOST', getenv('IDS_DB_HOST') ?: 'localhost');
define('DB_NAME', getenv('IDS_DB_NAME') ?: 'ids_system');
define('DB_USER', getenv('IDS_DB_USER') ?: 'root');
define('DB_PASS', getenv('IDS_DB_PASS') ?: '');
define('DB_CHARSET', 'utf8mb4');

function output(string $msg, bool $isCLI): void
{
    echo $isCLI ? $msg . "\n" : "<p>{$msg}</p>";
}

if (!$isCLI) {
    echo '<!DOCTYPE html><html><head><title>IDS Setup</title>';
    echo '<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">';
    echo '</head><body class="bg-dark text-light p-5"><div class="container"><h2>IDS System Setup</h2><hr>';
}

try {
    // Connect without database first
    $pdo = new PDO(
        "mysql:host=" . DB_HOST . ";charset=" . DB_CHARSET,
        DB_USER,
        DB_PASS,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
    );

    output("Connected to MySQL server.", $isCLI);

    // Create database
    $pdo->exec("CREATE DATABASE IF NOT EXISTS `" . DB_NAME . "` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
    output("Database '" . DB_NAME . "' created/verified.", $isCLI);

    $pdo->exec("USE `" . DB_NAME . "`");

    // Read and execute schema
    $schemaFile = __DIR__ . '/config/schema.sql';
    if (!file_exists($schemaFile)) {
        throw new Exception("Schema file not found: {$schemaFile}");
    }

    $schema = file_get_contents($schemaFile);

    // Remove CREATE DATABASE and USE statements (already done above)
    $schema = preg_replace('/CREATE DATABASE.*?;/is', '', $schema);
    $schema = preg_replace('/USE\s+\w+;/i', '', $schema);

    // Split by semicolons and execute each statement
    $statements = array_filter(array_map('trim', explode(';', $schema)));
    foreach ($statements as $stmt) {
        if (!empty($stmt)) {
            $pdo->exec($stmt);
        }
    }

    output("Database tables created successfully.", $isCLI);

    // Generate proper admin password hash
    $adminPassword = 'Admin@123';
    $hash = password_hash($adminPassword, PASSWORD_BCRYPT, ['cost' => 12]);

    $stmt = $pdo->prepare("
        INSERT INTO users (username, email, password_hash, role, is_active)
        VALUES ('admin', 'admin@ids-system.local', :hash, 'admin', 1)
        ON DUPLICATE KEY UPDATE password_hash = :hash2
    ");
    $stmt->execute([':hash' => $hash, ':hash2' => $hash]);

    output("Admin user created/updated.", $isCLI);
    output("", $isCLI);
    output("=== Setup Complete ===", $isCLI);
    output("Username: admin", $isCLI);
    output("Password: {$adminPassword}", $isCLI);
    output("", $isCLI);
    output("IMPORTANT: Change the admin password after first login!", $isCLI);

    // Create sample log file
    $logDir = __DIR__ . '/logs';
    if (!is_dir($logDir)) {
        mkdir($logDir, 0755, true);
    }

    $sampleLog = __DIR__ . '/logs/auth.log.sample';
    if (!file_exists($sampleLog)) {
        $sampleData = generateSampleLogs();
        file_put_contents($sampleLog, $sampleData);
        output("Sample auth.log created at logs/auth.log.sample", $isCLI);
    }

    // Insert sample data for demonstration
    insertSampleData($pdo);
    output("Sample data inserted for demonstration.", $isCLI);

} catch (Exception $e) {
    output("ERROR: " . $e->getMessage(), $isCLI);
    if (!$isCLI) echo '</div></body></html>';
    exit(1);
}

if (!$isCLI) {
    echo '<hr><a href="login.php" class="btn btn-primary">Go to Login</a>';
    echo '</div></body></html>';
}

function generateSampleLogs(): string
{
    $lines = [];
    $ips = ['192.168.1.100', '10.0.0.55', '172.16.0.22', '203.0.113.50', '198.51.100.10'];
    $users = ['admin', 'root', 'user1', 'test', 'john'];

    for ($i = 0; $i < 50; $i++) {
        $date = date('Y-m-d H:i:s', strtotime("-" . rand(0, 168) . " hours"));
        $ip = $ips[array_rand($ips)];
        $user = $users[array_rand($users)];
        $status = rand(0, 3) === 0 ? 'success' : 'failed';
        $reason = $status === 'failed' ? ' Invalid password' : '';
        $lines[] = "{$date} {$ip} {$user} {$status}{$reason}";
    }

    sort($lines);
    return implode("\n", $lines) . "\n";
}

function insertSampleData(PDO $pdo): void
{
    $ips = ['192.168.1.100', '10.0.0.55', '172.16.0.22', '203.0.113.50', '198.51.100.10', '45.33.32.156', '91.189.92.10'];
    $users = ['admin', 'root', 'user1', 'test', 'john', 'operator', 'backup'];

    // Insert sample login logs
    $stmt = $pdo->prepare("
        INSERT INTO login_logs (username, ip_address, status, failure_reason, attempted_at)
        VALUES (:user, :ip, :status, :reason, :time)
    ");

    for ($i = 0; $i < 100; $i++) {
        $hours = rand(0, 168);
        $status = rand(0, 3) === 0 ? 'success' : 'failed';
        $stmt->execute([
            ':user'   => $users[array_rand($users)],
            ':ip'     => $ips[array_rand($ips)],
            ':status' => $status,
            ':reason' => $status === 'failed' ? 'Invalid password' : null,
            ':time'   => date('Y-m-d H:i:s', strtotime("-{$hours} hours -" . rand(0, 59) . " minutes")),
        ]);
    }

    // Insert sample failed login attempts
    $stmt = $pdo->prepare("
        INSERT INTO failed_login_attempts (ip_address, username, attempt_count, is_flagged, threat_level, first_attempt, last_attempt)
        VALUES (:ip, :user, :count, :flagged, :threat, :first, :last)
    ");

    $threats = ['low', 'medium', 'high', 'critical'];
    foreach ($ips as $idx => $ip) {
        $count = rand(1, 30);
        $threat = $threats[min(3, intdiv($count, 7))];
        $stmt->execute([
            ':ip'      => $ip,
            ':user'    => $users[$idx % count($users)],
            ':count'   => $count,
            ':flagged' => $count >= 3 ? 1 : 0,
            ':threat'  => $threat,
            ':first'   => date('Y-m-d H:i:s', strtotime('-48 hours')),
            ':last'    => date('Y-m-d H:i:s', strtotime('-' . rand(0, 24) . ' hours')),
        ]);
    }

    // Insert sample alerts
    $alertTypes = ['failed_login', 'brute_force', 'account_lockout', 'suspicious_ip', 'unusual_frequency', 'repeated_username', 'suspicious_timing'];
    $severities = ['low', 'medium', 'high', 'critical'];

    $alertStmt = $pdo->prepare("
        INSERT INTO intrusion_alerts (alert_type, severity, ip_address, username, description, created_at)
        VALUES (:type, :severity, :ip, :user, :desc, :created)
    ");

    for ($i = 0; $i < 30; $i++) {
        $type = $alertTypes[array_rand($alertTypes)];
        $ip = $ips[array_rand($ips)];
        $user = $users[array_rand($users)];
        $severity = $severities[array_rand($severities)];

        $descriptions = [
            'failed_login'      => "Failed login attempt from {$ip} for user '{$user}'",
            'brute_force'       => "Brute-force attack detected from {$ip}: multiple failed attempts",
            'account_lockout'   => "Account '{$user}' locked after repeated failed attempts",
            'suspicious_ip'     => "Suspicious activity detected from IP {$ip}",
            'unusual_frequency' => "Unusual login frequency from {$ip}",
            'repeated_username' => "Repeated attacks on username '{$user}' from multiple IPs",
            'suspicious_timing' => "Off-hours login activity from {$ip}",
        ];

        $alertStmt->execute([
            ':type'     => $type,
            ':severity' => $severity,
            ':ip'       => $ip,
            ':user'     => $user,
            ':desc'     => $descriptions[$type],
            ':created'  => date('Y-m-d H:i:s', strtotime('-' . rand(0, 168) . ' hours')),
        ]);
    }

    // Insert a sample blocked IP
    $pdo->exec("
        INSERT IGNORE INTO blocked_ips (ip_address, reason, is_permanent, expires_at)
        VALUES ('203.0.113.50', 'Auto-blocked: Brute-force attack', 0, DATE_ADD(NOW(), INTERVAL 2 HOUR))
    ");
}
