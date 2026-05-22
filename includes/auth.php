<?php
/**
 * Authentication System
 */

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/session.php';
require_once __DIR__ . '/functions.php';

/**
 * Attempt user login
 */
function attemptLogin(string $username, string $password): array
{
    $pdo = getDBConnection();
    $ip = getClientIP();

    // Check if IP is blocked
    if (isIPBlocked($ip)) {
        logLoginAttempt(null, $username, $ip, 'failed', 'IP is blocked');
        return ['success' => false, 'message' => 'Your IP address has been blocked due to suspicious activity.'];
    }

    // Rate limiting
    if (isRateLimited($ip)) {
        logLoginAttempt(null, $username, $ip, 'failed', 'Rate limited');
        return ['success' => false, 'message' => 'Too many requests. Please try again later.'];
    }

    // Find user
    $stmt = $pdo->prepare("SELECT * FROM users WHERE username = :username LIMIT 1");
    $stmt->execute([':username' => $username]);
    $user = $stmt->fetch();

    if (!$user) {
        logLoginAttempt(null, $username, $ip, 'failed', 'User not found');
        trackFailedAttempt($ip, $username);
        return ['success' => false, 'message' => 'Invalid username or password.'];
    }

    // Check if account is locked
    if ($user['is_locked'] && $user['locked_until'] && strtotime($user['locked_until']) > time()) {
        $remaining = ceil((strtotime($user['locked_until']) - time()) / 60);
        logLoginAttempt($user['id'], $username, $ip, 'failed', 'Account locked');
        return ['success' => false, 'message' => "Account is locked. Try again in {$remaining} minute(s)."];
    }

    // Check if account is active
    if (!$user['is_active']) {
        logLoginAttempt($user['id'], $username, $ip, 'failed', 'Account disabled');
        return ['success' => false, 'message' => 'Account has been disabled. Contact administrator.'];
    }

    // Verify password
    if (!password_verify($password, $user['password_hash'])) {
        logLoginAttempt($user['id'], $username, $ip, 'failed', 'Invalid password');
        incrementFailedAttempts($user['id']);
        trackFailedAttempt($ip, $username);
        return ['success' => false, 'message' => 'Invalid username or password.'];
    }

    // Successful login
    resetFailedAttempts($user['id']);
    logLoginAttempt($user['id'], $username, $ip, 'success');

    // Update last login
    $stmt = $pdo->prepare("UPDATE users SET last_login = NOW(), last_login_ip = :ip WHERE id = :id");
    $stmt->execute([':ip' => $ip, ':id' => $user['id']]);

    // Set session
    regenerateSession();
    $_SESSION['user_id'] = $user['id'];
    $_SESSION['username'] = $user['username'];
    $_SESSION['user_role'] = $user['role'];
    $_SESSION['user_email'] = $user['email'];

    logSystemEvent('info', 'auth', "User {$username} logged in from {$ip}");

    return ['success' => true, 'message' => 'Login successful.', 'user' => [
        'id'       => $user['id'],
        'username' => $user['username'],
        'role'     => $user['role'],
    ]];
}

/**
 * Log a login attempt
 */
function logLoginAttempt(?int $userId, string $username, string $ip, string $status, ?string $reason = null): void
{
    try {
        $pdo = getDBConnection();
        $stmt = $pdo->prepare("
            INSERT INTO login_logs (user_id, username, ip_address, user_agent, status, failure_reason)
            VALUES (:user_id, :username, :ip, :ua, :status, :reason)
        ");
        $stmt->execute([
            ':user_id'  => $userId,
            ':username' => $username,
            ':ip'       => $ip,
            ':ua'       => $_SERVER['HTTP_USER_AGENT'] ?? null,
            ':status'   => $status,
            ':reason'   => $reason,
        ]);
    } catch (PDOException $e) {
        error_log("Failed to log login attempt: " . $e->getMessage());
    }
}

/**
 * Track failed login attempt for detection
 */
function trackFailedAttempt(string $ip, string $username): void
{
    try {
        $pdo = getDBConnection();

        // Update or insert failed attempt record
        $stmt = $pdo->prepare("
            SELECT id, attempt_count FROM failed_login_attempts
            WHERE ip_address = :ip AND username = :username
              AND last_attempt > DATE_SUB(NOW(), INTERVAL 1 HOUR)
            ORDER BY last_attempt DESC LIMIT 1
        ");
        $stmt->execute([':ip' => $ip, ':username' => $username]);
        $existing = $stmt->fetch();

        if ($existing) {
            $newCount = $existing['attempt_count'] + 1;
            $threatLevel = determineThreatLevel($newCount);
            $isFlagged = $newCount >= 3 ? 1 : 0;

            $stmt = $pdo->prepare("
                UPDATE failed_login_attempts
                SET attempt_count = :count, threat_level = :threat, is_flagged = :flagged, last_attempt = NOW()
                WHERE id = :id
            ");
            $stmt->execute([
                ':count'   => $newCount,
                ':threat'  => $threatLevel,
                ':flagged' => $isFlagged,
                ':id'      => $existing['id'],
            ]);
        } else {
            $stmt = $pdo->prepare("
                INSERT INTO failed_login_attempts (ip_address, username, attempt_count, threat_level)
                VALUES (:ip, :username, 1, 'low')
            ");
            $stmt->execute([':ip' => $ip, ':username' => $username]);
        }
    } catch (PDOException $e) {
        error_log("Failed to track attempt: " . $e->getMessage());
    }
}

/**
 * Determine threat level based on attempt count
 */
function determineThreatLevel(int $attempts): string
{
    if ($attempts >= 20) return SEVERITY_CRITICAL;
    if ($attempts >= 10) return SEVERITY_HIGH;
    if ($attempts >= 5) return SEVERITY_MEDIUM;
    return SEVERITY_LOW;
}

/**
 * Increment failed attempts on user record and handle lockout
 */
function incrementFailedAttempts(int $userId): void
{
    $pdo = getDBConnection();
    $maxAttempts = defined('MAX_LOGIN_ATTEMPTS') ? MAX_LOGIN_ATTEMPTS : 5;
    $lockoutDuration = defined('LOCKOUT_DURATION') ? LOCKOUT_DURATION : 900;

    $stmt = $pdo->prepare("
        UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = :id
    ");
    $stmt->execute([':id' => $userId]);

    // Check if should lock
    $stmt = $pdo->prepare("SELECT failed_attempts, username FROM users WHERE id = :id");
    $stmt->execute([':id' => $userId]);
    $user = $stmt->fetch();

    if ($user && $user['failed_attempts'] >= $maxAttempts) {
        $lockedUntil = date('Y-m-d H:i:s', time() + $lockoutDuration);
        $stmt = $pdo->prepare("UPDATE users SET is_locked = 1, locked_until = :until WHERE id = :id");
        $stmt->execute([':until' => $lockedUntil, ':id' => $userId]);

        // Create alert
        require_once __DIR__ . '/detection_engine.php';
        createAlert(
            'account_lockout',
            SEVERITY_HIGH,
            getClientIP(),
            $user['username'],
            "Account '{$user['username']}' locked after {$user['failed_attempts']} failed attempts",
            ['failed_attempts' => $user['failed_attempts'], 'locked_until' => $lockedUntil]
        );

        logSystemEvent('warning', 'auth', "Account {$user['username']} locked out after {$user['failed_attempts']} failed attempts");
    }
}

/**
 * Reset failed attempts after successful login
 */
function resetFailedAttempts(int $userId): void
{
    $pdo = getDBConnection();
    $stmt = $pdo->prepare("UPDATE users SET failed_attempts = 0, is_locked = 0, locked_until = NULL WHERE id = :id");
    $stmt->execute([':id' => $userId]);
}

/**
 * Logout user
 */
function logout(): void
{
    $username = $_SESSION['username'] ?? 'unknown';
    logSystemEvent('info', 'auth', "User {$username} logged out");
    destroySession();
}

/**
 * Create a new user
 */
function createUser(string $username, string $email, string $password, string $role = 'viewer'): array
{
    $pdo = getDBConnection();

    // Validate
    if (strlen($username) < 3) {
        return ['success' => false, 'message' => 'Username must be at least 3 characters.'];
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return ['success' => false, 'message' => 'Invalid email address.'];
    }
    if (strlen($password) < 8) {
        return ['success' => false, 'message' => 'Password must be at least 8 characters.'];
    }
    if (!in_array($role, ['admin', 'analyst', 'viewer'])) {
        return ['success' => false, 'message' => 'Invalid role.'];
    }

    // Check duplicates
    $stmt = $pdo->prepare("SELECT id FROM users WHERE username = :u OR email = :e LIMIT 1");
    $stmt->execute([':u' => $username, ':e' => $email]);
    if ($stmt->fetch()) {
        return ['success' => false, 'message' => 'Username or email already exists.'];
    }

    $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    $stmt = $pdo->prepare("
        INSERT INTO users (username, email, password_hash, role)
        VALUES (:username, :email, :hash, :role)
    ");
    $stmt->execute([
        ':username' => $username,
        ':email'    => $email,
        ':hash'     => $hash,
        ':role'     => $role,
    ]);

    logSystemEvent('info', 'user', "New user created: {$username} (role: {$role})");
    return ['success' => true, 'message' => 'User created successfully.', 'user_id' => (int)$pdo->lastInsertId()];
}

/**
 * Change user password
 */
function changePassword(int $userId, string $currentPassword, string $newPassword): array
{
    $pdo = getDBConnection();

    $stmt = $pdo->prepare("SELECT password_hash FROM users WHERE id = :id");
    $stmt->execute([':id' => $userId]);
    $user = $stmt->fetch();

    if (!$user || !password_verify($currentPassword, $user['password_hash'])) {
        return ['success' => false, 'message' => 'Current password is incorrect.'];
    }
    if (strlen($newPassword) < 8) {
        return ['success' => false, 'message' => 'New password must be at least 8 characters.'];
    }

    $hash = password_hash($newPassword, PASSWORD_BCRYPT, ['cost' => 12]);
    $stmt = $pdo->prepare("UPDATE users SET password_hash = :hash WHERE id = :id");
    $stmt->execute([':hash' => $hash, ':id' => $userId]);

    logSystemEvent('info', 'user', "Password changed for user ID {$userId}");
    return ['success' => true, 'message' => 'Password changed successfully.'];
}
