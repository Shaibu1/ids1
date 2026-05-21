/**
 * IDS System - Main JavaScript
 * Handles AJAX polling, Chart.js visualizations, and real-time updates
 */

const IDS = {
    charts: {},
    pollingTimer: null,
    chartTimer: null,

    init() {
        this.startPolling();
        this.updateAlertBadge();

        if (document.getElementById('alertTypeChart')) {
            this.initCharts();
            this.loadChartData();
            this.chartTimer = setInterval(() => this.loadChartData(), POLLING_INTERVAL * 6);
        }
    },

    // ─── AJAX Helper ─────────────────────────────────────────────
    async fetchAPI(endpoint, options = {}) {
        try {
            const response = await fetch(`${BASE_URL}/api/${endpoint}`, {
                headers: { 'Accept': 'application/json', ...options.headers },
                ...options,
            });
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            return await response.json();
        } catch (error) {
            console.error(`API Error (${endpoint}):`, error);
            return null;
        }
    },

    // ─── Real-Time Polling ───────────────────────────────────────
    startPolling() {
        this.pollDashboard();
        this.pollingTimer = setInterval(() => this.pollDashboard(), POLLING_INTERVAL);
    },

    async pollDashboard() {
        const data = await this.fetchAPI('statistics.php?type=dashboard');
        if (!data || !data.data) return;

        const { stats, health } = data.data;

        // Update stat cards
        this.animateValue('statTotalFailed', stats.total_failed);
        this.animateValue('statTotalSuccess', stats.total_success);
        this.animateValue('statFlagged', stats.flagged_attempts);
        this.animateValue('statBlockedIPs', stats.blocked_ips);
        this.animateValue('statActiveAlerts', stats.active_alerts);
        this.animateValue('statBruteForce', stats.brute_force_today);
        this.animateValue('statCritical', stats.critical_alerts);
        this.animateValue('statFailedToday', stats.failed_today);
        this.animateValue('statUniqueIPs', stats.unique_ips_today);

        // Update sidebar counts
        const alertCountEl = document.getElementById('sidebarAlertCount');
        if (alertCountEl) alertCountEl.textContent = stats.active_alerts;
        const blockedCountEl = document.getElementById('sidebarBlockedCount');
        if (blockedCountEl) blockedCountEl.textContent = stats.blocked_ips;

        // System health
        this.updateHealthIndicator(health);

        // Update alert badge
        this.updateAlertBadge(stats.active_alerts);

        // Update timestamp
        const timeEl = document.getElementById('lastUpdateTime');
        if (timeEl) timeEl.textContent = `Updated: ${new Date().toLocaleTimeString()}`;

        // Load recent alerts table
        this.loadRecentAlerts();
        this.loadFailedAttempts();
        this.loadRecentLogs();
    },

    animateValue(elementId, newValue) {
        const el = document.getElementById(elementId);
        if (!el) return;

        const current = parseInt(el.textContent) || 0;
        if (current === newValue) return;

        const duration = 500;
        const steps = 20;
        const increment = (newValue - current) / steps;
        let step = 0;

        const timer = setInterval(() => {
            step++;
            el.textContent = Math.round(current + increment * step).toLocaleString();
            if (step >= steps) {
                el.textContent = newValue.toLocaleString();
                clearInterval(timer);
            }
        }, duration / steps);
    },

    updateAlertBadge(count) {
        const badge = document.getElementById('alertCountBadge');
        if (!badge) return;

        if (count > 0) {
            badge.textContent = count > 99 ? '99+' : count;
            badge.style.display = 'inline-block';
            badge.classList.add('badge-pulse');
        } else {
            badge.style.display = 'none';
        }
    },

    updateHealthIndicator(health) {
        const el = document.getElementById('systemHealthIndicator');
        if (!el) return;

        const classes = { healthy: 'bg-success', warning: 'bg-warning text-dark', critical: 'bg-danger' };
        const icons = { healthy: 'check-circle', warning: 'exclamation-triangle', critical: 'x-circle' };

        el.innerHTML = `
            <span class="badge ${classes[health.status] || classes.healthy}">
                <i class="bi bi-${icons[health.status] || icons.healthy} me-1"></i>
                ${health.status.charAt(0).toUpperCase() + health.status.slice(1)}
            </span>
        `;
    },

    // ─── Load Recent Alerts ──────────────────────────────────────
    async loadRecentAlerts() {
        const container = document.getElementById('recentAlertsTable');
        if (!container) return;

        const data = await this.fetchAPI('alerts.php?limit=10&resolved=0');
        if (!data || !data.data) return;

        if (data.data.length === 0) {
            container.innerHTML = '<tr><td colspan="6" class="text-center text-muted py-4">No active alerts</td></tr>';
            return;
        }

        container.innerHTML = data.data.map(alert => `
            <tr class="fade-in">
                <td>
                    <span class="severity-indicator severity-${alert.severity}"></span>
                    <span class="badge ${this.severityClass(alert.severity)}">${alert.severity}</span>
                </td>
                <td>${this.escapeHtml(this.alertTypeLabel(alert.alert_type))}</td>
                <td><code>${this.escapeHtml(alert.ip_address)}</code></td>
                <td class="text-truncate" style="max-width:250px;" title="${this.escapeHtml(alert.description)}">
                    ${this.escapeHtml(alert.description)}
                </td>
                <td><small class="text-muted">${this.timeAgo(alert.created_at)}</small></td>
                <td>
                    <button class="btn btn-sm btn-outline-success" onclick="IDS.resolveAlert(${alert.id})" title="Resolve">
                        <i class="bi bi-check-lg"></i>
                    </button>
                </td>
            </tr>
        `).join('');
    },

    // ─── Load Failed Attempts ────────────────────────────────────
    async loadFailedAttempts() {
        const container = document.getElementById('failedAttemptsTable');
        if (!container) return;

        const data = await this.fetchAPI('failed_attempts.php?limit=10&flagged=1');
        if (!data || !data.data) return;

        if (data.data.length === 0) {
            container.innerHTML = '<tr><td colspan="5" class="text-center text-muted py-4">No flagged attempts</td></tr>';
            return;
        }

        container.innerHTML = data.data.map(attempt => `
            <tr class="fade-in">
                <td><code>${this.escapeHtml(attempt.ip_address)}</code></td>
                <td>${this.escapeHtml(attempt.username)}</td>
                <td><strong>${attempt.attempt_count}</strong></td>
                <td><span class="badge ${this.severityClass(attempt.threat_level)}">${attempt.threat_level}</span></td>
                <td>
                    <small class="text-muted">${this.timeAgo(attempt.last_attempt)}</small>
                    <button class="btn btn-sm btn-outline-danger ms-2" onclick="IDS.blockIPPrompt('${this.escapeHtml(attempt.ip_address)}')" title="Block IP">
                        <i class="bi bi-slash-circle"></i>
                    </button>
                </td>
            </tr>
        `).join('');
    },

    // ─── Load Recent Logs ────────────────────────────────────────
    async loadRecentLogs() {
        const container = document.getElementById('recentLogsTable');
        if (!container) return;

        const data = await this.fetchAPI('logs.php?limit=10');
        if (!data || !data.data) return;

        if (data.data.length === 0) {
            container.innerHTML = '<tr><td colspan="5" class="text-center text-muted py-4">No login logs</td></tr>';
            return;
        }

        container.innerHTML = data.data.map(log => `
            <tr class="fade-in">
                <td>
                    <span class="badge ${log.status === 'success' ? 'bg-success' : 'bg-danger'}">
                        ${log.status}
                    </span>
                </td>
                <td>${this.escapeHtml(log.username)}</td>
                <td><code>${this.escapeHtml(log.ip_address)}</code></td>
                <td><small class="text-muted">${log.failure_reason || '-'}</small></td>
                <td><small class="text-muted">${this.timeAgo(log.attempted_at)}</small></td>
            </tr>
        `).join('');
    },

    // ─── Charts ──────────────────────────────────────────────────
    initCharts() {
        const defaultOptions = {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { labels: { color: '#e9ecef', font: { size: 11 } } }
            },
            scales: {
                x: { ticks: { color: '#8b929a' }, grid: { color: 'rgba(255,255,255,0.05)' } },
                y: { ticks: { color: '#8b929a' }, grid: { color: 'rgba(255,255,255,0.05)' } }
            }
        };

        // Alert Type Pie Chart
        const alertTypeCtx = document.getElementById('alertTypeChart');
        if (alertTypeCtx) {
            this.charts.alertType = new Chart(alertTypeCtx, {
                type: 'doughnut',
                data: { labels: [], datasets: [{ data: [], backgroundColor: ['#dc3545','#ffc107','#0dcaf0','#198754','#6f42c1','#fd7e14','#20c997'] }] },
                options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom', labels: { color: '#e9ecef', padding: 15, font: { size: 11 } } } } }
            });
        }

        // Login Trend Line Chart
        const loginTrendCtx = document.getElementById('loginTrendChart');
        if (loginTrendCtx) {
            this.charts.loginTrend = new Chart(loginTrendCtx, {
                type: 'line',
                data: { labels: [], datasets: [
                    { label: 'Failed', data: [], borderColor: '#dc3545', backgroundColor: 'rgba(220,53,69,0.1)', tension: 0.3, fill: true },
                    { label: 'Success', data: [], borderColor: '#198754', backgroundColor: 'rgba(25,135,84,0.1)', tension: 0.3, fill: true }
                ] },
                options: defaultOptions
            });
        }

        // Top IPs Bar Chart
        const topIPsCtx = document.getElementById('topIPsChart');
        if (topIPsCtx) {
            this.charts.topIPs = new Chart(topIPsCtx, {
                type: 'bar',
                data: { labels: [], datasets: [{ label: 'Alerts', data: [], backgroundColor: '#dc3545' }] },
                options: { ...defaultOptions, indexAxis: 'y', plugins: { ...defaultOptions.plugins, legend: { display: false } } }
            });
        }

        // Severity Distribution
        const severityCtx = document.getElementById('severityChart');
        if (severityCtx) {
            this.charts.severity = new Chart(severityCtx, {
                type: 'pie',
                data: { labels: [], datasets: [{ data: [], backgroundColor: ['#dc3545','#ffc107','#0dcaf0','#6c757d'] }] },
                options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom', labels: { color: '#e9ecef', padding: 15, font: { size: 11 } } } } }
            });
        }

        // Hourly Distribution
        const hourlyCtx = document.getElementById('hourlyChart');
        if (hourlyCtx) {
            this.charts.hourly = new Chart(hourlyCtx, {
                type: 'bar',
                data: { labels: [], datasets: [{ label: 'Failed Attempts', data: [], backgroundColor: 'rgba(220,53,69,0.6)', borderColor: '#dc3545', borderWidth: 1 }] },
                options: defaultOptions
            });
        }
    },

    async loadChartData() {
        const data = await this.fetchAPI('statistics.php?type=charts');
        if (!data || !data.data) return;

        const { by_type, by_severity, daily_trend, login_trend, top_ips, hourly_dist } = data.data;

        // Alert Type Chart
        if (this.charts.alertType && by_type.length) {
            this.charts.alertType.data.labels = by_type.map(r => this.alertTypeLabel(r.alert_type));
            this.charts.alertType.data.datasets[0].data = by_type.map(r => r.count);
            this.charts.alertType.update('none');
        }

        // Login Trend Chart
        if (this.charts.loginTrend && login_trend.length) {
            this.charts.loginTrend.data.labels = login_trend.map(r => r.date);
            this.charts.loginTrend.data.datasets[0].data = login_trend.map(r => r.failed);
            this.charts.loginTrend.data.datasets[1].data = login_trend.map(r => r.success);
            this.charts.loginTrend.update('none');
        }

        // Top IPs Chart
        if (this.charts.topIPs && top_ips.length) {
            this.charts.topIPs.data.labels = top_ips.map(r => r.ip_address);
            this.charts.topIPs.data.datasets[0].data = top_ips.map(r => r.alert_count);
            this.charts.topIPs.update('none');
        }

        // Severity Chart
        if (this.charts.severity && by_severity.length) {
            this.charts.severity.data.labels = by_severity.map(r => r.severity.charAt(0).toUpperCase() + r.severity.slice(1));
            this.charts.severity.data.datasets[0].data = by_severity.map(r => r.count);
            this.charts.severity.update('none');
        }

        // Hourly Distribution
        if (this.charts.hourly && hourly_dist.length) {
            const hours = Array.from({length: 24}, (_, i) => `${i}:00`);
            const hourData = new Array(24).fill(0);
            hourly_dist.forEach(r => { hourData[parseInt(r.hour)] = parseInt(r.count); });
            this.charts.hourly.data.labels = hours;
            this.charts.hourly.data.datasets[0].data = hourData;
            this.charts.hourly.update('none');
        }
    },

    // ─── Actions ─────────────────────────────────────────────────
    async resolveAlert(alertId) {
        const data = await this.fetchAPI('alerts.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'resolve', alert_id: alertId }),
        });

        if (data && data.success) {
            this.showToast('Alert resolved successfully.', 'success');
            this.pollDashboard();
        } else {
            this.showToast('Failed to resolve alert.', 'danger');
        }
    },

    blockIPPrompt(ip) {
        if (confirm(`Block IP address ${ip}?`)) {
            this.blockIP(ip, 'Blocked from dashboard', false, 120);
        }
    },

    async blockIP(ip, reason, permanent, duration) {
        const data = await this.fetchAPI('failed_attempts.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'block_ip', ip_address: ip, reason, permanent, duration }),
        });

        if (data && data.success) {
            this.showToast(`IP ${ip} blocked.`, 'success');
            this.pollDashboard();
        } else {
            this.showToast('Failed to block IP.', 'danger');
        }
    },

    async unblockIP(ip) {
        if (!confirm(`Unblock IP address ${ip}?`)) return;

        const data = await this.fetchAPI('failed_attempts.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ action: 'unblock_ip', ip_address: ip }),
        });

        if (data && data.success) {
            this.showToast(`IP ${ip} unblocked.`, 'success');
            this.pollDashboard();
        } else {
            this.showToast('Failed to unblock IP.', 'danger');
        }
    },

    // ─── Utilities ───────────────────────────────────────────────
    severityClass(severity) {
        const map = { critical: 'bg-danger', high: 'bg-warning text-dark', medium: 'bg-info text-dark', low: 'bg-secondary' };
        return map[severity] || 'bg-light text-dark';
    },

    alertTypeLabel(type) {
        const map = {
            failed_login: 'Failed Login', brute_force: 'Brute Force', account_lockout: 'Account Lockout',
            suspicious_ip: 'Suspicious IP', unusual_frequency: 'Unusual Frequency',
            repeated_username: 'Repeated Username', suspicious_timing: 'Suspicious Timing'
        };
        return map[type] || type.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
    },

    timeAgo(datetime) {
        const diff = Math.floor((Date.now() - new Date(datetime).getTime()) / 1000);
        if (diff < 60) return `${diff}s ago`;
        if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
        if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
        if (diff < 604800) return `${Math.floor(diff / 86400)}d ago`;
        return new Date(datetime).toLocaleDateString();
    },

    escapeHtml(str) {
        if (!str) return '';
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    },

    showToast(message, type = 'info') {
        const container = document.getElementById('toastContainer') || (() => {
            const div = document.createElement('div');
            div.id = 'toastContainer';
            div.className = 'ids-toast';
            document.body.appendChild(div);
            return div;
        })();

        const toast = document.createElement('div');
        toast.className = `alert alert-${type} alert-dismissible fade show shadow mb-2`;
        toast.innerHTML = `
            <i class="bi bi-${type === 'success' ? 'check-circle' : type === 'danger' ? 'x-circle' : 'info-circle'} me-2"></i>
            ${message}
            <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
        `;
        container.appendChild(toast);

        setTimeout(() => {
            toast.classList.remove('show');
            setTimeout(() => toast.remove(), 300);
        }, 4000);
    },
};

// ─── Detection Engine Runner ─────────────────────────────────────
async function runDetectionEngine() {
    IDS.showToast('Running detection engine...', 'info');
    const data = await IDS.fetchAPI('alerts.php', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'run_detection' }),
    });

    if (data && data.success) {
        IDS.showToast('Detection engine completed.', 'success');
        IDS.pollDashboard();
        if (IDS.charts.alertType) IDS.loadChartData();
    } else {
        IDS.showToast('Detection engine failed.', 'danger');
    }
}

// Initialize on DOM ready
document.addEventListener('DOMContentLoaded', () => IDS.init());
