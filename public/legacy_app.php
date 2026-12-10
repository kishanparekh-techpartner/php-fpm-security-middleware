<?php
// Handle JSON API requests (fetch, raw XHR, and jQuery $.ajax)
$ct = $_SERVER['CONTENT_TYPE'] ?? '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && stripos($ct, 'application/json') !== false) {
    header('Content-Type: application/json; charset=UTF-8');
    echo json_encode([
        'status' => 'ok',
        'received_clean_json' => mw_get_json_body(),
    ]);
    exit;
}

// Handle standard Form POST & jQuery $.post() URL-encoded requests
$username = $_POST['username'] ?? '';
$email    = $_POST['email'] ?? '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['jq_form_test'])) {
    header('Content-Type: application/json; charset=UTF-8');
    echo json_encode([
        'status' => 'ok',
        'received_clean_post' => $_POST,
    ]);
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Legacy PHP 8 App — Full Middleware & jQuery 3.6 POC</title>
    <style>
        body { font-family: system-ui, sans-serif; max-width: 640px; margin: 36px auto; color: #1f2937; }
        .card { border: 1px solid #cbd5e1; padding: 20px; border-radius: 8px; background: #f8fafc; }
        label { display: block; margin-top: 10px; font-weight: 600; }
        input { width: 100%; box-sizing: border-box; padding: 8px; margin-top: 4px; }
        button { margin-top: 12px; margin-right: 6px; padding: 8px 12px; cursor: pointer; }
        pre { background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; overflow-x: auto; }
    </style>
    <script src="jquery-3.6.4.min.js"></script>
</head>
<body>
    <div class="card" style="border-left: 4px solid #1d4ed8;">
        <h2 style="color: #1e3a8a; margin-top: 0;">Legacy PHP 8 Page (With jQuery 3.6.4)</h2>

        <!-- 1. Form POST Test -->
        <form method="POST">
            <label for="username">Username (Sensitive Field):</label>
            <input type="text" id="username" name="username" value="<?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?>">

            <label for="email">Email (Sensitive Field):</label>
            <input type="email" id="email" name="email" value="<?= htmlspecialchars($email, ENT_QUOTES, 'UTF-8') ?>">

            <button type="submit">Submit Encrypted Form</button>
        </form>

        <?php if ($username !== '' || $email !== ''): ?>
            <p style="color: #15803d;">
                Server Decrypted &amp; Sanitized:
                <strong><?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?></strong>
                (<?= htmlspecialchars($email, ENT_QUOTES, 'UTF-8') ?>)
            </p>
        <?php endif; ?>

        <hr>

        <!-- 2. Inline onclick & jQuery .toggle() Visibility Test -->
        <button type="button" onclick="alert('Refactored inline onclick executed cleanly under strict CSP!')">
            Test Inline onclick
        </button>
        <button type="button" id="btnJqToggle">Toggle Hidden Box (jQuery)</button>
        <div id="jqHiddenBox" style="display: none; margin-top: 10px; padding: 10px; background: #dcfce7; border: 1px solid #86efac;">
            jQuery 3.6 <code>.toggle()</code> / <code>.show()</code> works cleanly under strict CSP!
        </div>

        <!-- 3. Encrypted fetch() & jQuery $.ajax() Tests -->
        <div>
            <button type="button" id="btnFetch">Test fetch() JSON</button>
            <button type="button" id="btnJqJson">Test jQuery $.ajax() JSON</button>
            <button type="button" id="btnJqPost">Test jQuery $.post() Form</button>
        </div>

        <h4>Decrypted Server Response:</h4>
        <pre id="jsonOut">Click any AJAX button above to verify encrypted transit...</pre>
    </div>

    <script>
        // Test 1: Modern fetch() JSON POST
        document.getElementById('btnFetch').addEventListener('click', async function () {
            const out = document.getElementById('jsonOut');
            out.textContent = 'Sending encrypted fetch() request...';
            const res = await fetch('legacy_app.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ transport: 'fetch', pan: '  ABCDE1234F\u0000  ' })
            });
            out.textContent = await res.text();
        });

        // Test 2: jQuery 3.6 $.ajax() JSON + $.post() Form + .toggle()
        $(function () {
            $('#btnJqToggle').on('click', function () {
                $('#jqHiddenBox').toggle();
            });

            $('#btnJqJson').on('click', function () {
                $('#jsonOut').text('Sending encrypted jQuery $.ajax() JSON...');
                $.ajax({
                    url: 'legacy_app.php',
                    method: 'POST',
                    contentType: 'application/json',
                    data: JSON.stringify({ transport: 'jquery-ajax-json', ssn: '  123-45-6789\u0000  ' }),
                    success: function (data) {
                        $('#jsonOut').text(JSON.stringify(data, null, 2));
                    }
                });
            });

            $('#btnJqPost').on('click', function () {
                $('#jsonOut').text('Sending encrypted jQuery $.post() form...');
                $.post('legacy_app.php', { jq_form_test: '1', pan: '  XYZPQ9876L\u0000  ' }, function (data) {
                    $('#jsonOut').text(JSON.stringify(data, null, 2));
                }, 'json');
            });
        });
    </script>
</body>
</html>
