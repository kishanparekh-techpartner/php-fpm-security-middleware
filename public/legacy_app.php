<?php
// Handle JSON API requests (both fetch and XHR)
$ct = $_SERVER['CONTENT_TYPE'] ?? '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && stripos($ct, 'application/json') !== false) {
    header('Content-Type: application/json; charset=UTF-8');
    echo json_encode([
        'status' => 'ok',
        'received_clean_json' => mw_get_json_body(),
    ]);
    exit;
}

// Handle standard Form POST (automatically decrypted & sanitized into $_POST)
$username = $_POST['username'] ?? '';
$email    = $_POST['email'] ?? '';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Legacy PHP 8 App — Full Middleware POC</title>
    <style>
        body { font-family: system-ui, sans-serif; max-width: 620px; margin: 36px auto; color: #1f2937; }
        .card { border: 1px solid #cbd5e1; padding: 20px; border-radius: 8px; background: #f8fafc; }
        label { display: block; margin-top: 10px; font-weight: 600; }
        input { width: 100%; box-sizing: border-box; padding: 8px; margin-top: 4px; }
        button { margin-top: 12px; margin-right: 8px; padding: 8px 14px; cursor: pointer; }
        pre { background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; overflow-x: auto; }
    </style>
</head>
<body>
    <div class="card" style="border-left: 4px solid #1d4ed8;">
        <h2 style="color: #1e3a8a; margin-top: 0;">Legacy PHP 8 Page (Untouched Source)</h2>

        <!-- 1. Form POST Test (Fields in CRYPTO_SENSITIVE_FIELDS are encrypted on output too) -->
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

        <!-- 2. Inline onclick CSP Test -->
        <button type="button" onclick="alert('Refactored inline onclick executed cleanly under strict CSP!')">
            Test Inline onclick
        </button>

        <!-- 3. Encrypted fetch() & XHR ($.ajax) JSON Tests -->
        <button type="button" id="btnFetch">Test Encrypted fetch()</button>
        <button type="button" id="btnXhr">Test Encrypted XHR ($.ajax)</button>

        <h4>Decrypted JSON Response:</h4>
        <pre id="jsonOut">Click "Test Encrypted fetch()" or "Test Encrypted XHR"...</pre>
    </div>

    <script>
        // Test 1: Modern fetch() JSON POST
        document.getElementById('btnFetch').addEventListener('click', async function () {
            const out = document.getElementById('jsonOut');
            out.textContent = 'Sending encrypted fetch() request...';
            const res = await fetch('legacy_app.php', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    transport: 'fetch',
                    pan: '  ABCDE1234F\u0000  '
                })
            });
            out.textContent = await res.text();
        });

        // Test 2: Classic XMLHttpRequest (used by jQuery $.ajax / $.post)
        document.getElementById('btnXhr').addEventListener('click', function () {
            const out = document.getElementById('jsonOut');
            out.textContent = 'Sending encrypted XHR request...';
            const xhr = new XMLHttpRequest();
            xhr.open('POST', 'legacy_app.php', true);
            xhr.setRequestHeader('Content-Type', 'application/json');
            xhr.onreadystatechange = function () {
                if (xhr.readyState === 4) {
                    out.textContent = xhr.responseText;
                }
            };
            xhr.send(JSON.stringify({
                transport: 'xhr',
                ssn: '  123-45-6789\u0000  '
            }));
        });
    </script>
</body>
</html>
