<?php
// LFI twin router for PHP's built-in server. Loopback lab only.
// TWIN_MODE=vuln includes the requested file and logs User-Agent to TWIN_LOG.
// TWIN_MODE=fixed returns a static not-found page without including anything.
$mode = getenv('TWIN_MODE') ?: 'vuln';
$log = getenv('TWIN_LOG') ?: (sys_get_temp_dir() . '/bhs_lfi_access.log');
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);

if ($path === '/health') {
    header('Content-Type: application/json');
    echo json_encode(['ok' => true, 'mode' => $mode]);
    return true;
}

$ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
@file_put_contents($log, $ua . "\n", FILE_APPEND);

if ($mode === 'fixed') {
    http_response_code(200);
    header('Content-Type: text/plain');
    echo "not found";
    return true;
}

$file = $_GET['file'] ?? '';
if ($file === '') {
    header('Content-Type: text/plain');
    echo "ok";
    return true;
}
@include $file;
return true;
