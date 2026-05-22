<?php
/**
 * Logout
 */

require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/includes/session.php';
require_once __DIR__ . '/includes/functions.php';
require_once __DIR__ . '/includes/auth.php';

logout();
header('Location: ' . BASE_URL . '/login.php');
exit;
