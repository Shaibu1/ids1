<!-- Sidebar Navigation -->
<nav class="sidebar bg-dark border-end border-secondary" id="sidebar">
    <div class="p-3">
        <h6 class="text-uppercase text-muted small fw-bold mb-3">
            <i class="bi bi-grid me-1"></i> Navigation
        </h6>
        <ul class="nav flex-column">
            <li class="nav-item">
                <a class="nav-link <?= $_currentPage === 'dashboard' ? 'active' : '' ?>" href="<?= BASE_URL ?>/admin/dashboard.php">
                    <i class="bi bi-speedometer2 me-2"></i> Dashboard
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link <?= $_currentPage === 'reports' ? 'active' : '' ?>" href="<?= BASE_URL ?>/admin/reports.php">
                    <i class="bi bi-file-earmark-bar-graph me-2"></i> Reports
                </a>
            </li>
            <?php if (hasRole('admin')): ?>
            <li class="nav-item">
                <a class="nav-link <?= $_currentPage === 'users' ? 'active' : '' ?>" href="<?= BASE_URL ?>/admin/users.php">
                    <i class="bi bi-people me-2"></i> Users
                </a>
            </li>
            <?php endif; ?>
        </ul>

        <h6 class="text-uppercase text-muted small fw-bold mb-3 mt-4">
            <i class="bi bi-shield-exclamation me-1"></i> Monitoring
        </h6>
        <ul class="nav flex-column">
            <li class="nav-item">
                <a class="nav-link" href="<?= BASE_URL ?>/admin/dashboard.php#alerts">
                    <i class="bi bi-exclamation-triangle me-2"></i> Active Alerts
                    <span class="badge bg-danger ms-auto" id="sidebarAlertCount">0</span>
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link" href="<?= BASE_URL ?>/admin/dashboard.php#blocked">
                    <i class="bi bi-slash-circle me-2"></i> Blocked IPs
                    <span class="badge bg-warning text-dark ms-auto" id="sidebarBlockedCount">0</span>
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link" href="<?= BASE_URL ?>/admin/dashboard.php#failed">
                    <i class="bi bi-x-octagon me-2"></i> Failed Logins
                </a>
            </li>
        </ul>

        <h6 class="text-uppercase text-muted small fw-bold mb-3 mt-4">
            <i class="bi bi-gear me-1"></i> System
        </h6>
        <ul class="nav flex-column">
            <li class="nav-item">
                <a class="nav-link" href="#" onclick="runDetectionEngine(); return false;">
                    <i class="bi bi-play-circle me-2"></i> Run Detection
                </a>
            </li>
            <li class="nav-item">
                <a class="nav-link text-danger" href="<?= BASE_URL ?>/logout.php">
                    <i class="bi bi-box-arrow-right me-2"></i> Logout
                </a>
            </li>
        </ul>

        <!-- System Health -->
        <div class="mt-4 p-3 rounded bg-dark border border-secondary">
            <h6 class="small text-muted mb-2"><i class="bi bi-heart-pulse me-1"></i> System Health</h6>
            <div id="systemHealthIndicator">
                <span class="badge bg-success">
                    <i class="bi bi-check-circle me-1"></i> Healthy
                </span>
            </div>
            <small class="text-muted d-block mt-1" id="lastUpdateTime">--</small>
        </div>
    </div>
</nav>
