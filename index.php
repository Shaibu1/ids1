<?php
/**
 * IDS System - Entry Point
 */

require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/includes/session.php';

if (isLoggedIn()) {
    header('Location: ' . BASE_URL . '/admin/dashboard.php');
} else {
    header('Location: ' . BASE_URL . '/login.php');
}
exit;
