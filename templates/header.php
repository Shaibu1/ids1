<?php
require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/functions.php';
$_currentPage = basename($_SERVER['PHP_SELF'], '.php');
?>
<!DOCTYPE html>
<html lang="en" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= e($pageTitle ?? APP_NAME) ?></title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.2/font/bootstrap-icons.min.css" rel="stylesheet">
    <link href="<?= BASE_URL ?>/assets/css/style.css" rel="stylesheet">
</head>
<body>
<?php if (isLoggedIn()): ?>
<!-- Top Navigation -->
<nav class="navbar navbar-expand-lg navbar-dark bg-dark fixed-top border-bottom border-secondary" style="z-index: 1040;">
    <div class="container-fluid">
        <a class="navbar-brand d-flex align-items-center" href="<?= BASE_URL ?>/admin/dashboard.php">
            <i class="bi bi-shield-lock-fill text-danger me-2 fs-4"></i>
            <span class="fw-bold">IDS</span>
            <span class="text-muted ms-2 d-none d-sm-inline small">Intrusion Detection System</span>
        </a>

        <div class="d-flex align-items-center">
            <!-- Alert Badge -->
            <div class="me-3 position-relative" id="alertBadgeContainer">
                <a href="<?= BASE_URL ?>/admin/dashboard.php" class="text-light">
                    <i class="bi bi-bell-fill fs-5"></i>
                    <span class="position-absolute top-0 start-100 translate-middle badge rounded-pill bg-danger" id="alertCountBadge" style="display:none;">
                        0
                    </span>
                </a>
            </div>

            <!-- User Menu -->
            <div class="dropdown">
                <button class="btn btn-outline-light btn-sm dropdown-toggle" type="button" data-bs-toggle="dropdown">
                    <i class="bi bi-person-circle me-1"></i>
                    <?= e($_SESSION['username'] ?? 'User') ?>
                    <span class="badge bg-info ms-1"><?= e($_SESSION['user_role'] ?? '') ?></span>
                </button>
                <ul class="dropdown-menu dropdown-menu-end dropdown-menu-dark">
                    <li><a class="dropdown-item" href="<?= BASE_URL ?>/admin/dashboard.php"><i class="bi bi-speedometer2 me-2"></i>Dashboard</a></li>
                    <li><hr class="dropdown-divider"></li>
                    <li><a class="dropdown-item text-danger" href="<?= BASE_URL ?>/logout.php"><i class="bi bi-box-arrow-right me-2"></i>Logout</a></li>
                </ul>
            </div>
        </div>
    </div>
</nav>

<div class="d-flex" style="margin-top: 56px;">
    <?php include __DIR__ . '/sidebar.php'; ?>
    <main class="flex-grow-1 p-4" style="margin-left: 250px; min-height: calc(100vh - 56px);">
<?php endif; ?>
