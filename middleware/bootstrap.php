<?php
declare(strict_types=1);

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/MiddlewareUtils.php';
require_once __DIR__ . '/CryptoMiddleware.php';
require_once __DIR__ . '/RequestSanitizer.php';
require_once __DIR__ . '/ResponseCspFilter.php';

CryptoMiddleware::handleInbound();
RequestSanitizer::handle();
ResponseCspFilter::register();
