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

// Handle both forms & the jQuery URL-encoded request, sent with the method chosen at the top of the page
$method   = $_SERVER['REQUEST_METHOD'] === 'POST' ? 'POST' : 'GET';
$in       = $method === 'POST' ? $_POST : $_GET;
$field    = static fn(string $name): string => is_string($in[$name] ?? null) ? $in[$name] : '';
$username = $field('username');
$email    = $field('email');
$pan      = $field('pan');
if (isset($in['jq_form_test'])) {
    header('Content-Type: application/json; charset=UTF-8');
    echo json_encode([
        'status' => 'ok',
        'method_seen_by_php' => $method,
        'received_clean_fields' => $in,
    ]);
    exit;
}

// Handle the array field demo. A legacy page can receive anything, so every value is checked and escaped.
function h(string $v): string
{
    return htmlspecialchars($v, ENT_QUOTES, 'UTF-8');
}
function has_script_code(string $v): bool
{
    return preg_match('~<\s*/?\s*script|<[^>]*\son\w+\s*=|javascript\s*:~i', $v) === 1;
}
$isFormDemo  = isset($in['username']);
$isArrayDemo = $field('action') === 'save_items';
$chosen      = $in !== [] ? $method : 'POST';
$items   = array_values(array_filter((array)($in['items'] ?? []), 'is_string'));
$colours = array_values(array_filter((array)($in['colours'] ?? []), 'is_string'));
$phones  = array_filter((array)($in['phone'] ?? []), 'is_string');
if (!$isArrayDemo) {
    $items  = ['Plain text', '</script><script>window.injected = 1</script>', '"><img src="x" onerror="window.injected = 1">'];
    $phones = ['home' => '022-5550100', 'work' => '022-5550101'];
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Legacy PHP 8 App — Full Middleware & jQuery 3.6 POC</title>
    <link rel="icon" href="favicon.ico"> <!-- Relative: the file next to this page, whatever the web root is -->
    <style>
        body { font-family: system-ui, sans-serif; max-width: 640px; margin: 36px auto; color: #1f2937; }
        .card { border: 1px solid #cbd5e1; padding: 20px; border-radius: 8px; background: #f8fafc; }
        label { display: block; margin-top: 10px; font-weight: 600; }
        input:not([type="radio"]) { width: 100%; box-sizing: border-box; padding: 8px; margin-top: 4px; }
        button { margin-top: 12px; margin-right: 6px; padding: 8px 12px; cursor: pointer; }
        #mwVersion { margin: -10px 0 10px; font-size: 12px; color: #64748b; }
        pre { background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; overflow-x: auto; }
    </style>
    <script src="jquery-3.6.4.min.js"></script>
</head>
<body>
    <div class="card" style="border-left: 4px solid #1d4ed8;">
        <h2 style="color: #1e3a8a; margin-top: 0;">Legacy PHP 8 Page (With jQuery 3.6.4)</h2>
        <p id="mwVersion">Middleware <?= defined('MIDDLEWARE_VERSION') ? h(MIDDLEWARE_VERSION) : 'not loaded (check auto_prepend_file)' ?><?= class_exists('MiddlewareUtils') ? ' &middot; ' . h(MiddlewareUtils::browserLabel()) : '' ?></p>

        <!-- Submission method for every form on this page -->
        <fieldset id="methodChoice">
            <legend>Submit with</legend>
            <label><input type="radio" name="demo_method" value="POST"<?= $chosen === 'POST' ? ' checked' : '' ?>> POST</label>
            <label><input type="radio" name="demo_method" value="GET"<?= $chosen === 'GET' ? ' checked' : '' ?>> GET</label>
        </fieldset>
        <?php if ($isFormDemo || $isArrayDemo): ?>
            <ul id="methodResult">
                <li>PHP sees the method <strong><?= $method ?></strong> and finds the fields in <code>$_<?= $method ?></code></li>
                <li id="urlCheck">Checking the address bar...</li>
            </ul>
        <?php endif; ?>

        <!-- 1. Form Test -->
        <form method="<?= $chosen ?>" class="demo-form">
            <label for="username">Username (Sensitive Field):</label>
            <input type="text" id="username" name="username" value="<?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?>">

            <label for="email">Email (Sensitive Field):</label>
            <input type="email" id="email" name="email" value="<?= htmlspecialchars($email, ENT_QUOTES, 'UTF-8') ?>">

            <label for="pan">PAN (Sensitive Field):</label>
            <input type="text" id="pan" name="pan" value="<?= h($pan) ?>">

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

        <!-- Array fields and script tags in values -->
        <h3>Array Fields &amp; Script Tags in Values</h3>
        <form method="<?= $chosen ?>" id="arrayForm" class="demo-form">
            <label>items[] (two of them hold script code):</label>
            <?php foreach ($items as $item): ?>
                <input type="text" name="items[]" value="<?= h($item) ?>">
            <?php endforeach; ?>

            <label for="colours">colours[] (multi-select):</label>
            <select id="colours" name="colours[]" multiple size="3">
                <?php foreach (['red', 'green', 'blue'] as $c): ?>
                    <option value="<?= $c ?>"<?= in_array($c, $isArrayDemo ? $colours : ['red', 'blue'], true) ? ' selected' : '' ?>><?= $c ?></option>
                <?php endforeach; ?>
            </select>

            <label>phone[home] and phone[work] (sensitive fields):</label>
            <?php foreach ($phones as $kind => $number): ?>
                <input type="text" name="phone[<?= h((string)$kind) ?>]" value="<?= h($number) ?>">
            <?php endforeach; ?>

            <button type="submit" name="action" value="save_items">Submit Arrays</button>
        </form>

        <?php if ($isArrayDemo): ?>
            <h4>Received by PHP:</h4>
            <ul id="received">
                <?php foreach ($items as $item): ?>
                    <li>
                        <?= h($item) ?> <strong><?= has_script_code($item) ? '[script code found, shown as text]' : '[clean]' ?></strong>
                        <!-- The value inside an inline handler: JSON for JavaScript first, then escaped for HTML -->
                        <button type="button" class="show-item" onclick="document.getElementById('itemOut').textContent = <?= h((string)json_encode($item, JSON_UNESCAPED_SLASHES)) ?>">Show</button>
                    </li>
                <?php endforeach; ?>
            </ul>
            <pre id="itemOut">Click "Show" to pass a value through an inline onclick...</pre>
            <ul>
                <li><?= count($items) === 3 ? 'PASS' : 'FAIL' ?>: items[] arrived with <?= count($items) ?> of 3 values</li>
                <li>INFO: colours[] arrived as <?= h(implode(', ', $colours) ?: '(none)') ?></li>
                <li><?= count($phones) === 2 ? 'PASS' : 'FAIL' ?>: phone[home] and phone[work] arrived</li>
                <li>PASS: the clicked button arrived (action = save_items)</li>
                <li id="injectionCheck">Checking whether injected script code ran...</li>
            </ul>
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
            <button type="button" id="btnJqPost">Test jQuery Form (chosen method)</button>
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

        // The chosen method applies to both forms and to the jQuery form button
        const chosenMethod = () => document.querySelector('input[name="demo_method"]:checked').value;
        const applyMethod = () => document.querySelectorAll('.demo-form').forEach(form => form.setAttribute('method', chosenMethod()));
        document.getElementById('methodChoice').addEventListener('change', applyMethod);
        window.addEventListener('pageshow', applyMethod); // The browser may restore an earlier choice

        // Submitted values must not be readable in the address bar
        const urlCheck = document.getElementById('urlCheck');
        if (urlCheck) {
            const names = Array.from(new URLSearchParams(location.search).keys());
            const readable = names.filter(name => name !== '_p');
            urlCheck.textContent = readable.length ? 'FAIL: readable in the address bar: ' + readable.join(', ')
                : names.length ? 'PASS: the address bar shows only the encrypted _p value'
                : 'PASS: the address bar shows no field at all';
        }

        // Array demo: script code in a value must never run
        window.addEventListener('load', function () {
            const check = document.getElementById('injectionCheck');
            if (check) check.textContent = (window.injected ? 'FAIL: injected script code ran' : 'PASS: injected script code did not run');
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
                const method = chosenMethod();
                $('#jsonOut').text('Sending jQuery form with ' + method + '...');
                $.ajax({ url: 'legacy_app.php', method: method, dataType: 'json', data: { jq_form_test: '1', pan: '  XYZPQ9876L\u0000  ', items: ['a', 'b', '\u003Cscript>c\u003C/script>'] }, success: function (data) {
                    const note = method === 'GET' ? 'NOTE: the middleware does not encrypt the URL of an AJAX GET call, so this test PAN was readable there. Use POST.\n\n' : '';
                    $('#jsonOut').text(note + JSON.stringify(data, null, 2));
                } });
            });
        });
    </script>
</body>
</html>
