<?php
/**
 * User Management Page (Admin Only)
 */

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/functions.php';
require_once __DIR__ . '/../includes/auth.php';

requireRole('admin');

$pageTitle = 'User Management - ' . APP_NAME;
$pdo = getDBConnection();
$message = '';
$messageType = '';

// Handle form submissions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!validateCSRFToken($_POST['csrf_token'] ?? '')) {
        $message = 'Invalid request.';
        $messageType = 'danger';
    } else {
        $action = $_POST['action'] ?? '';

        if ($action === 'create_user') {
            $result = createUser(
                trim($_POST['username'] ?? ''),
                trim($_POST['email'] ?? ''),
                $_POST['password'] ?? '',
                $_POST['role'] ?? 'viewer'
            );
            $message = $result['message'];
            $messageType = $result['success'] ? 'success' : 'danger';
        }

        if ($action === 'toggle_status') {
            $userId = (int)($_POST['user_id'] ?? 0);
            if ($userId && $userId !== getCurrentUserId()) {
                $stmt = $pdo->prepare("UPDATE users SET is_active = NOT is_active WHERE id = :id");
                $stmt->execute([':id' => $userId]);
                $message = 'User status updated.';
                $messageType = 'success';
            }
        }

        if ($action === 'unlock_account') {
            $userId = (int)($_POST['user_id'] ?? 0);
            if ($userId) {
                $stmt = $pdo->prepare("UPDATE users SET is_locked = 0, locked_until = NULL, failed_attempts = 0 WHERE id = :id");
                $stmt->execute([':id' => $userId]);
                $message = 'Account unlocked.';
                $messageType = 'success';
            }
        }

        if ($action === 'delete_user') {
            $userId = (int)($_POST['user_id'] ?? 0);
            if ($userId && $userId !== getCurrentUserId()) {
                $stmt = $pdo->prepare("DELETE FROM users WHERE id = :id");
                $stmt->execute([':id' => $userId]);
                $message = 'User deleted.';
                $messageType = 'success';
                logSystemEvent('warning', 'user', "User ID {$userId} deleted by admin");
            }
        }

        if ($action === 'reset_password') {
            $userId = (int)($_POST['user_id'] ?? 0);
            $newPassword = $_POST['new_password'] ?? '';
            if ($userId && strlen($newPassword) >= 8) {
                $hash = password_hash($newPassword, PASSWORD_BCRYPT, ['cost' => 12]);
                $stmt = $pdo->prepare("UPDATE users SET password_hash = :hash WHERE id = :id");
                $stmt->execute([':hash' => $hash, ':id' => $userId]);
                $message = 'Password reset successfully.';
                $messageType = 'success';
                logSystemEvent('info', 'user', "Password reset for user ID {$userId} by admin");
            } else {
                $message = 'Password must be at least 8 characters.';
                $messageType = 'danger';
            }
        }
    }
}

// Fetch users
$users = $pdo->query("SELECT * FROM users ORDER BY created_at DESC")->fetchAll();

include __DIR__ . '/../templates/header.php';
?>

<div class="d-flex justify-content-between align-items-center mb-4">
    <div>
        <h4 class="mb-1 fw-bold"><i class="bi bi-people me-2"></i>User Management</h4>
        <p class="text-muted mb-0 small">Manage system users and access control</p>
    </div>
    <button class="btn btn-primary btn-sm" data-bs-toggle="modal" data-bs-target="#createUserModal">
        <i class="bi bi-person-plus me-1"></i> Add User
    </button>
</div>

<?php if ($message): ?>
    <div class="alert alert-<?= e($messageType) ?> alert-dismissible fade show" role="alert">
        <?= e($message) ?>
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
    </div>
<?php endif; ?>

<!-- Users Table -->
<div class="panel mb-4">
    <div class="panel-header">
        <h5><i class="bi bi-table me-2"></i>All Users (<?= count($users) ?>)</h5>
    </div>
    <div class="panel-body p-0">
        <div class="table-responsive">
            <table class="table table-dark table-hover alert-table mb-0">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Username</th>
                        <th>Email</th>
                        <th>Role</th>
                        <th>Status</th>
                        <th>Failed</th>
                        <th>Last Login</th>
                        <th>Created</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($users as $user): ?>
                    <tr>
                        <td><?= $user['id'] ?></td>
                        <td>
                            <strong><?= e($user['username']) ?></strong>
                            <?php if ($user['id'] == getCurrentUserId()): ?>
                                <span class="badge bg-primary ms-1">You</span>
                            <?php endif; ?>
                        </td>
                        <td><?= e($user['email']) ?></td>
                        <td><span class="badge bg-info"><?= e($user['role']) ?></span></td>
                        <td>
                            <?php if ($user['is_locked']): ?>
                                <span class="badge bg-danger">Locked</span>
                            <?php elseif ($user['is_active']): ?>
                                <span class="badge bg-success">Active</span>
                            <?php else: ?>
                                <span class="badge bg-secondary">Disabled</span>
                            <?php endif; ?>
                        </td>
                        <td>
                            <?php if ($user['failed_attempts'] > 0): ?>
                                <span class="text-danger"><?= $user['failed_attempts'] ?></span>
                            <?php else: ?>
                                0
                            <?php endif; ?>
                        </td>
                        <td><small><?= $user['last_login'] ? e(formatDateTime($user['last_login'])) : 'Never' ?></small></td>
                        <td><small><?= e(formatDateTime($user['created_at'])) ?></small></td>
                        <td>
                            <?php if ($user['id'] != getCurrentUserId()): ?>
                                <div class="btn-group btn-group-sm">
                                    <!-- Toggle Status -->
                                    <form method="POST" class="d-inline">
                                        <?= csrfField() ?>
                                        <input type="hidden" name="action" value="toggle_status">
                                        <input type="hidden" name="user_id" value="<?= $user['id'] ?>">
                                        <button type="submit" class="btn btn-outline-<?= $user['is_active'] ? 'warning' : 'success' ?>" title="<?= $user['is_active'] ? 'Disable' : 'Enable' ?>">
                                            <i class="bi bi-<?= $user['is_active'] ? 'pause' : 'play' ?>"></i>
                                        </button>
                                    </form>

                                    <?php if ($user['is_locked']): ?>
                                    <!-- Unlock -->
                                    <form method="POST" class="d-inline">
                                        <?= csrfField() ?>
                                        <input type="hidden" name="action" value="unlock_account">
                                        <input type="hidden" name="user_id" value="<?= $user['id'] ?>">
                                        <button type="submit" class="btn btn-outline-info" title="Unlock">
                                            <i class="bi bi-unlock"></i>
                                        </button>
                                    </form>
                                    <?php endif; ?>

                                    <!-- Reset Password -->
                                    <button class="btn btn-outline-primary" title="Reset Password"
                                            onclick="document.getElementById('resetUserId').value=<?= $user['id'] ?>; document.getElementById('resetUsername').textContent='<?= e($user['username']) ?>'"
                                            data-bs-toggle="modal" data-bs-target="#resetPasswordModal">
                                        <i class="bi bi-key"></i>
                                    </button>

                                    <!-- Delete -->
                                    <form method="POST" class="d-inline" onsubmit="return confirm('Delete user <?= e($user['username']) ?>?')">
                                        <?= csrfField() ?>
                                        <input type="hidden" name="action" value="delete_user">
                                        <input type="hidden" name="user_id" value="<?= $user['id'] ?>">
                                        <button type="submit" class="btn btn-outline-danger" title="Delete">
                                            <i class="bi bi-trash"></i>
                                        </button>
                                    </form>
                                </div>
                            <?php else: ?>
                                <span class="text-muted small">Current user</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>

<!-- Create User Modal -->
<div class="modal fade" id="createUserModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content bg-dark border-secondary">
            <form method="POST">
                <?= csrfField() ?>
                <input type="hidden" name="action" value="create_user">
                <div class="modal-header border-secondary">
                    <h5 class="modal-title"><i class="bi bi-person-plus me-2"></i>Create User</h5>
                    <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <div class="mb-3">
                        <label class="form-label small">Username</label>
                        <input type="text" class="form-control bg-dark text-light border-secondary" name="username" required minlength="3">
                    </div>
                    <div class="mb-3">
                        <label class="form-label small">Email</label>
                        <input type="email" class="form-control bg-dark text-light border-secondary" name="email" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label small">Password</label>
                        <input type="password" class="form-control bg-dark text-light border-secondary" name="password" required minlength="8">
                    </div>
                    <div class="mb-3">
                        <label class="form-label small">Role</label>
                        <select class="form-select bg-dark text-light border-secondary" name="role">
                            <option value="viewer">Viewer</option>
                            <option value="analyst">Analyst</option>
                            <option value="admin">Admin</option>
                        </select>
                    </div>
                </div>
                <div class="modal-footer border-secondary">
                    <button type="button" class="btn btn-secondary btn-sm" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" class="btn btn-primary btn-sm">Create User</button>
                </div>
            </form>
        </div>
    </div>
</div>

<!-- Reset Password Modal -->
<div class="modal fade" id="resetPasswordModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content bg-dark border-secondary">
            <form method="POST">
                <?= csrfField() ?>
                <input type="hidden" name="action" value="reset_password">
                <input type="hidden" name="user_id" id="resetUserId">
                <div class="modal-header border-secondary">
                    <h5 class="modal-title"><i class="bi bi-key me-2"></i>Reset Password for <span id="resetUsername"></span></h5>
                    <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <div class="mb-3">
                        <label class="form-label small">New Password</label>
                        <input type="password" class="form-control bg-dark text-light border-secondary" name="new_password" required minlength="8">
                    </div>
                </div>
                <div class="modal-footer border-secondary">
                    <button type="button" class="btn btn-secondary btn-sm" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" class="btn btn-primary btn-sm">Reset Password</button>
                </div>
            </form>
        </div>
    </div>
</div>

<?php include __DIR__ . '/../templates/footer.php'; ?>
