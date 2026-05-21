<?php
/**
 * Secure Session Management
 */

if (session_status() === PHP_SESSION_NONE) {
    ini_set('session.use_strict_mode', 1);
    ini_set('session.use_only_cookies', 1);
    ini_set('session.cookie_httponly', 1);
    ini_set('session.cookie_samesite', 'Strict');

    if (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on') {
        ini_set('session.cookie_secure', 1);
    }

    session_start();
}

/**
 * Regenerate session ID to prevent fixation attacks
 */
function regenerateSession(): void
{
    session_regenerate_id(true);
    $_SESSION['_created'] = time();
}

/**
 * Check if session has expired
 */
function isSessionExpired(): bool
{
    if (!isset($_SESSION['_created'])) {
        return true;
    }

    $lifetime = defined('SESSION_LIFETIME') ? SESSION_LIFETIME : 3600;
    return (time() - $_SESSION['_created']) > $lifetime;
}

/**
 * Generate CSRF token
 */
function generateCSRFToken(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/**
 * Validate CSRF token
 */
function validateCSRFToken(string $token): bool
{
    if (empty($_SESSION['csrf_token'])) {
        return false;
    }
    return hash_equals($_SESSION['csrf_token'], $token);
}

/**
 * Get CSRF hidden input field
 */
function csrfField(): string
{
    $token = generateCSRFToken();
    return '<input type="hidden" name="csrf_token" value="' . htmlspecialchars($token, ENT_QUOTES, 'UTF-8') . '">';
}

/**
 * Destroy session completely
 */
function destroySession(): void
{
    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            $params['secure'],
            $params['httponly']
        );
    }

    session_destroy();
}

/**
 * Check if user is logged in
 */
function isLoggedIn(): bool
{
    return isset($_SESSION['user_id']) && !isSessionExpired();
}

/**
 * Get current user ID
 */
function getCurrentUserId(): ?int
{
    return $_SESSION['user_id'] ?? null;
}

/**
 * Get current user role
 */
function getCurrentUserRole(): ?string
{
    return $_SESSION['user_role'] ?? null;
}

/**
 * Check if current user has required role
 */
function hasRole(string ...$roles): bool
{
    $currentRole = getCurrentUserRole();
    return $currentRole !== null && in_array($currentRole, $roles, true);
}

/**
 * Require authentication - redirect to login if not authenticated
 */
function requireAuth(): void
{
    if (!isLoggedIn()) {
        if (isSessionExpired() && isset($_SESSION['user_id'])) {
            destroySession();
        }
        header('Location: ' . (defined('BASE_URL') ? BASE_URL : '') . '/login.php');
        exit;
    }
}

/**
 * Require specific role
 */
function requireRole(string ...$roles): void
{
    requireAuth();
    if (!hasRole(...$roles)) {
        http_response_code(403);
        die('Access denied. Insufficient permissions.');
    }
}
