<?php if (isLoggedIn()): ?>
    </main>
</div><!-- end d-flex -->
<?php endif; ?>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<script>
    const BASE_URL = '<?= BASE_URL ?>';
    const POLLING_INTERVAL = <?= defined('POLLING_INTERVAL') ? POLLING_INTERVAL : 5000 ?>;
</script>
<script src="<?= BASE_URL ?>/assets/js/ids.js"></script>
</body>
</html>
