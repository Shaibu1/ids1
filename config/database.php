<?php
/**
 * Database Configuration
 * IDS - Intrusion Detection System
 */

define('DB_HOST', getenv('IDS_DB_HOST') ?: 'localhost');
define('DB_NAME', getenv('IDS_DB_NAME') ?: 'ids_system');
define('DB_USER', getenv('IDS_DB_USER') ?: 'root');
define('DB_PASS', getenv('IDS_DB_PASS') ?: '');
define('DB_CHARSET', 'utf8mb4');

// Application settings
define('APP_NAME', 'IDS - Intrusion Detection System');
define('APP_VERSION', '1.0.0');
define('BASE_URL', getenv('IDS_BASE_URL') ?: '/ids-system');

// Security settings
define('MAX_LOGIN_ATTEMPTS', 5);
define('LOCKOUT_DURATION', 900); // 15 minutes in seconds
define('SESSION_LIFETIME', 3600); // 1 hour
define('BRUTE_FORCE_WINDOW', 300); // 5 minutes window for brute-force detection
define('BRUTE_FORCE_THRESHOLD', 10); // attempts within window
define('SUSPICIOUS_FREQUENCY_THRESHOLD', 20); // login attempts per minute
define('RATE_LIMIT_WINDOW', 60); // 1 minute
define('RATE_LIMIT_MAX_REQUESTS', 60); // max requests per window

// Threat severity levels
define('SEVERITY_LOW', 'low');
define('SEVERITY_MEDIUM', 'medium');
define('SEVERITY_HIGH', 'high');
define('SEVERITY_CRITICAL', 'critical');

// AJAX polling interval (milliseconds)
define('POLLING_INTERVAL', 5000);

/**
 * Get PDO database connection
 */
function getDBConnection(): PDO
{
    static $pdo = null;

    if ($pdo === null) {
        $dsn = "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=" . DB_CHARSET;
        $options = [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ];

        try {
            $pdo = new PDO($dsn, DB_USER, DB_PASS, $options);
        } catch (PDOException $e) {
            error_log("Database connection failed: " . $e->getMessage());
            http_response_code(500);
            die(json_encode(['error' => 'Database connection failed']));
        }
    }

    return $pdo;
}
