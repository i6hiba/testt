<?php
declare(strict_types=1);

const DEVICE_STORE_FILE = __DIR__ . '/.device_recognition_store.json';
const ATTENDANCE_STORE_FILE = __DIR__ . '/.attendance_store.json';
const SECURITY_LOG_FILE = __DIR__ . '/security.log';
const TRUSTED_DEVICE_COOKIE = 'trusted_device_token';

function getClientIp(): string
{
    $keys = ['HTTP_CF_CONNECTING_IP', 'HTTP_CLIENT_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR'];

    foreach ($keys as $key) {
        if (!empty($_SERVER[$key])) {
            $value = trim(explode(',', (string) $_SERVER[$key])[0]);
            if (filter_var($value, FILTER_VALIDATE_IP)) {
                return $value;
            }
        }
    }

    return 'Unavailable';
}

function normalizeEmail(string $email): string
{
    return strtolower(trim($email));
}

function loadJsonFile(string $path, array $default): array
{
    if (!file_exists($path)) {
        return $default;
    }

    $json = file_get_contents($path);
    if ($json === false || trim($json) === '') {
        return $default;
    }

    $decoded = json_decode($json, true);
    return is_array($decoded) ? $decoded : $default;
}

function saveJsonFile(string $path, array $data): void
{
    $handle = fopen($path, 'c+');
    if ($handle === false) {
        return;
    }

    if (flock($handle, LOCK_EX)) {
        ftruncate($handle, 0);
        rewind($handle);
        fwrite($handle, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        fflush($handle);
        flock($handle, LOCK_UN);
    }

    fclose($handle);
}

function loadDeviceStore(): array
{
    $store = loadJsonFile(DEVICE_STORE_FILE, [
        'users' => [],
        'device_owner_by_signature' => [],
        'device_owner_by_fingerprint' => [],
        'device_owner_by_installation' => [],
        'trusted_tokens' => [],
    ]);

    $store['users'] = isset($store['users']) && is_array($store['users']) ? $store['users'] : [];
    $store['device_owner_by_signature'] = isset($store['device_owner_by_signature']) && is_array($store['device_owner_by_signature']) ? $store['device_owner_by_signature'] : [];
    $store['device_owner_by_fingerprint'] = isset($store['device_owner_by_fingerprint']) && is_array($store['device_owner_by_fingerprint']) ? $store['device_owner_by_fingerprint'] : [];
    $store['device_owner_by_installation'] = isset($store['device_owner_by_installation']) && is_array($store['device_owner_by_installation']) ? $store['device_owner_by_installation'] : [];
    $store['trusted_tokens'] = isset($store['trusted_tokens']) && is_array($store['trusted_tokens']) ? $store['trusted_tokens'] : [];

    return $store;
}

function saveDeviceStore(array $store): void
{
    saveJsonFile(DEVICE_STORE_FILE, $store);
}

function loadAttendanceStore(): array
{
    $store = loadJsonFile(ATTENDANCE_STORE_FILE, ['records' => []]);
    $store['records'] = isset($store['records']) && is_array($store['records']) ? $store['records'] : [];
    return $store;
}

function saveAttendanceStore(array $store): void
{
    saveJsonFile(ATTENDANCE_STORE_FILE, $store);
}

function logSecurityEvent(string $eventType, array $details = []): void
{
    $entry = [
        'timestamp_utc' => gmdate('c'),
        'event_type' => $eventType,
        'ip' => getClientIp(),
        'user_agent' => (string) ($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown'),
        'details' => $details,
    ];

    file_put_contents(SECURITY_LOG_FILE, json_encode($entry, JSON_UNESCAPED_SLASHES) . PHP_EOL, FILE_APPEND | LOCK_EX);
}

function hashEmail(string $email): string
{
    $secret = (string) getenv('DEVICE_ACCOUNT_HMAC_SECRET');
    if ($secret === '') {
        $secret = 'replace-this-with-a-real-secret-in-production-please';
    }

    return hash_hmac('sha256', $email, $secret);
}

function createUniqueId(string $prefix): string
{
    try {
        return $prefix . '_' . bin2hex(random_bytes(10));
    } catch (Throwable $e) {
        return $prefix . '_' . substr(hash('sha256', uniqid((string) mt_rand(), true)), 0, 20);
    }
}

function detectBrowser(string $ua): string
{
    $map = [
        'Edg/' => 'Edge',
        'OPR/' => 'Opera',
        'Chrome/' => 'Chrome',
        'Firefox/' => 'Firefox',
        'Safari/' => 'Safari',
    ];

    foreach ($map as $needle => $name) {
        if (stripos($ua, $needle) !== false) {
            if ($name === 'Safari' && stripos($ua, 'Chrome/') !== false) {
                continue;
            }
            return $name;
        }
    }

    return 'Unknown Browser';
}

function detectOs(string $ua): string
{
    if (stripos($ua, 'Windows') !== false) {
        return 'Windows';
    }
    if (stripos($ua, 'Mac OS X') !== false) {
        return 'macOS';
    }
    if (stripos($ua, 'Android') !== false) {
        return 'Android';
    }
    if (stripos($ua, 'iPhone') !== false || stripos($ua, 'iPad') !== false) {
        return 'iOS';
    }
    if (stripos($ua, 'Linux') !== false) {
        return 'Linux';
    }

    return 'Unknown OS';
}

function detectDeviceType(string $ua): string
{
    if (stripos($ua, 'iPad') !== false || stripos($ua, 'Tablet') !== false) {
        return 'Tablet';
    }
    if (stripos($ua, 'Mobi') !== false || stripos($ua, 'Android') !== false || stripos($ua, 'iPhone') !== false) {
        return 'Mobile';
    }

    return 'Desktop';
}

function cleanSignalValue(mixed $value, int $maxLength = 80): string
{
    $text = trim((string) $value);
    if ($text === '') {
        return 'Unknown';
    }

    $text = preg_replace('/[\x00-\x1F\x7F]/u', '', $text) ?? 'Unknown';
    if (strlen($text) > $maxLength) {
        $text = substr($text, 0, $maxLength);
    }

    return $text !== '' ? $text : 'Unknown';
}

function parseSignals(string $signalsRaw): ?array
{
    if (strlen($signalsRaw) > 4096) {
        return null;
    }

    $decoded = json_decode($signalsRaw, true);
    if (!is_array($decoded)) {
        return null;
    }

    $ua = (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');

    return [
        'browser' => cleanSignalValue($decoded['browser'] ?? detectBrowser($ua), 40),
        'os' => cleanSignalValue($decoded['os'] ?? detectOs($ua), 40),
        'device_type' => cleanSignalValue($decoded['device_type'] ?? detectDeviceType($ua), 20),
        'screen' => cleanSignalValue($decoded['screen'] ?? 'Unknown', 40),
        'timezone' => cleanSignalValue($decoded['timezone'] ?? 'Unknown', 60),
        'language' => cleanSignalValue($decoded['language'] ?? 'Unknown', 20),
        'platform' => cleanSignalValue($decoded['platform'] ?? 'Unknown', 40),
        'device_pixel_ratio' => cleanSignalValue($decoded['device_pixel_ratio'] ?? 'Unknown', 20),
        'hardware_concurrency' => cleanSignalValue($decoded['hardware_concurrency'] ?? 'Unknown', 20),
        'max_touch_points' => cleanSignalValue($decoded['max_touch_points'] ?? 'Unknown', 20),
        'installation_id' => cleanSignalValue($decoded['installation_id'] ?? '', 120),
        'ip' => getClientIp(),
    ];
}

function validateSignalsAgainstUserAgent(array $signals): bool
{
    $ua = (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');
    $checks = [
        'browser' => detectBrowser($ua),
        'os' => detectOs($ua),
        'device_type' => detectDeviceType($ua),
    ];

    foreach ($checks as $field => $expected) {
        $actual = (string) ($signals[$field] ?? 'Unknown');
        if (
            stripos($expected, 'Unknown') !== 0 &&
            stripos($actual, 'Unknown') !== 0 &&
            strtolower($actual) !== strtolower($expected)
        ) {
            return false;
        }
    }

    return true;
}

function buildDeviceSignature(array $signals): string
{
    return hash('sha256', strtolower(implode('|', [
        (string) ($signals['browser'] ?? ''),
        (string) ($signals['os'] ?? ''),
        (string) ($signals['platform'] ?? ''),
        (string) ($signals['device_type'] ?? ''),
        (string) ($signals['screen'] ?? ''),
        (string) ($signals['timezone'] ?? ''),
        (string) ($signals['language'] ?? ''),
        (string) ($signals['device_pixel_ratio'] ?? ''),
        (string) ($signals['hardware_concurrency'] ?? ''),
        (string) ($signals['max_touch_points'] ?? ''),
    ])));
}

function buildDeviceFingerprint(array $signals): string
{
    return hash('sha256', strtolower(implode('|', [
        (string) ($signals['os'] ?? ''),
        (string) ($signals['platform'] ?? ''),
        (string) ($signals['device_type'] ?? ''),
        (string) ($signals['screen'] ?? ''),
        (string) ($signals['timezone'] ?? ''),
        (string) ($signals['device_pixel_ratio'] ?? ''),
        (string) ($signals['hardware_concurrency'] ?? ''),
        (string) ($signals['max_touch_points'] ?? ''),
    ])));
}

function buildDeviceLabel(array $signals): string
{
    return (string) ($signals['browser'] ?? 'Unknown Browser') . ' on ' . (string) ($signals['os'] ?? 'Unknown OS');
}

function ipPattern(string $ip): string
{
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return 'Unavailable';
    }

    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        return substr($ip, 0, 12) . '*';
    }

    $parts = explode('.', $ip);
    return count($parts) === 4 ? $parts[0] . '.' . $parts[1] . '.*.*' : 'Unavailable';
}

function scoreSignals(array $current, array $stored): int
{
    $weights = [
        'os' => 3,
        'device_type' => 2,
        'screen' => 2,
        'timezone' => 1,
        'language' => 1,
        'browser' => 1,
    ];

    $score = 0;
    foreach ($weights as $field => $weight) {
        if (($current[$field] ?? '') !== '' && ($current[$field] ?? '') === ($stored[$field] ?? null)) {
            $score += $weight;
        }
    }

    return $score;
}

function createTrustedToken(): string
{
    try {
        return bin2hex(random_bytes(32));
    } catch (Throwable $e) {
        return hash('sha256', uniqid((string) mt_rand(), true));
    }
}

function hashTrustedToken(string $token): string
{
    return hash('sha256', $token);
}

function setTrustedCookie(string $token): void
{
    setcookie(TRUSTED_DEVICE_COOKIE, $token, [
        'expires' => time() + 60 * 60 * 24 * 180,
        'path' => '/',
        'secure' => isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        'httponly' => true,
        'samesite' => 'Strict',
    ]);

    $_COOKIE[TRUSTED_DEVICE_COOKIE] = $token;
}

function clearTrustedCookie(): void
{
    setcookie(TRUSTED_DEVICE_COOKIE, '', [
        'expires' => time() - 3600,
        'path' => '/',
        'secure' => isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        'httponly' => true,
        'samesite' => 'Strict',
    ]);

    unset($_COOKIE[TRUSTED_DEVICE_COOKIE]);
}

function storeTrustedSession(array $sessionData): void
{
    $_SESSION['trusted_auth'] = $sessionData;
}

function clearTrustedSession(): void
{
    unset($_SESSION['trusted_auth']);
}

function getTrustedSession(): ?array
{
    $value = $_SESSION['trusted_auth'] ?? null;
    return is_array($value) ? $value : null;
}

function issueTrustedAccess(array &$store, string $emailHash, string $userId, string $deviceId, string $signature): void
{
    $token = createTrustedToken();
    $store['trusted_tokens'][hashTrustedToken($token)] = [
        'email_hash' => $emailHash,
        'user_id' => $userId,
        'device_id' => $deviceId,
        'signature' => $signature,
        'created_at' => gmdate('c'),
        'last_used_at' => gmdate('c'),
    ];

    setTrustedCookie($token);
    storeTrustedSession([
        'email_hash' => $emailHash,
        'user_id' => $userId,
        'device_id' => $deviceId,
        'signature' => $signature,
    ]);
}

function revokeTrustedAccess(): void
{
    clearTrustedCookie();
    clearTrustedSession();
}

function resolveTrustedAuthFromCookie(array &$store, ?string $expectedSignature = null): ?array
{
    $token = (string) ($_COOKIE[TRUSTED_DEVICE_COOKIE] ?? '');
    if ($token === '') {
        return null;
    }

    $tokenHash = hashTrustedToken($token);
    $tokenRow = $store['trusted_tokens'][$tokenHash] ?? null;
    if (!is_array($tokenRow)) {
        return null;
    }

    $emailHash = (string) ($tokenRow['email_hash'] ?? '');
    $userId = (string) ($tokenRow['user_id'] ?? '');
    $deviceId = (string) ($tokenRow['device_id'] ?? '');
    $storedSignature = (string) ($tokenRow['signature'] ?? '');
    $userRow = $store['users'][$emailHash] ?? null;
    $deviceRow = is_array($userRow) ? ($userRow['devices'][$deviceId] ?? null) : null;

    if (!is_array($userRow) || !is_array($deviceRow)) {
        return null;
    }

    if ($expectedSignature !== null && $storedSignature !== $expectedSignature) {
        return null;
    }

    $store['trusted_tokens'][$tokenHash]['last_used_at'] = gmdate('c');
    $store['users'][$emailHash]['devices'][$deviceId]['last_seen'] = gmdate('c');
    $store['users'][$emailHash]['devices'][$deviceId]['last_ip'] = getClientIp();

    $sessionData = [
        'email_hash' => $emailHash,
        'user_id' => $userId,
        'device_id' => $deviceId,
        'signature' => $storedSignature,
    ];

    storeTrustedSession($sessionData);
    return $sessionData;
}

function getAttendanceHistory(string $userId): array
{
    $store = loadAttendanceStore();
    $records = array_values(array_filter($store['records'], static function ($record) use ($userId): bool {
        return is_array($record) && (string) ($record['user_id'] ?? '') === $userId;
    }));

    usort($records, static function (array $a, array $b): int {
        return strcmp((string) ($b['date_utc'] ?? ''), (string) ($a['date_utc'] ?? ''));
    });

    return array_slice($records, 0, 7);
}

function getTodayAttendanceRecord(string $userId, string $deviceId): ?array
{
    $store = loadAttendanceStore();
    $today = gmdate('Y-m-d');

    foreach ($store['records'] as $record) {
        if (
            (string) ($record['date_utc'] ?? '') === $today &&
            (string) ($record['user_id'] ?? '') === $userId &&
            (string) ($record['device_id'] ?? '') === $deviceId
        ) {
            return $record;
        }
    }

    return null;
}

function markCheckIn(string $emailHash, string $userId, string $deviceId): array
{
    $store = loadAttendanceStore();
    $today = gmdate('Y-m-d');

    foreach ($store['records'] as $record) {
        if (
            (string) ($record['date_utc'] ?? '') === $today &&
            (string) ($record['user_id'] ?? '') === $userId &&
            (string) ($record['device_id'] ?? '') === $deviceId
        ) {
            return ['status' => 'already_checked_in', 'record' => $record];
        }
    }

    $record = [
        'date_utc' => $today,
        'check_in_utc' => gmdate('c'),
        'check_out_utc' => null,
        'email_hash' => $emailHash,
        'user_id' => $userId,
        'device_id' => $deviceId,
        'ip' => getClientIp(),
    ];

    $store['records'][] = $record;
    saveAttendanceStore($store);

    return ['status' => 'checked_in', 'record' => $record];
}

function markCheckOut(string $emailHash, string $userId, string $deviceId): array
{
    $store = loadAttendanceStore();
    $today = gmdate('Y-m-d');

    foreach ($store['records'] as $index => $record) {
        if (
            (string) ($record['date_utc'] ?? '') === $today &&
            (string) ($record['user_id'] ?? '') === $userId &&
            (string) ($record['device_id'] ?? '') === $deviceId
        ) {
            if (!empty($record['check_out_utc'])) {
                return ['status' => 'already_checked_out', 'record' => $record];
            }

            $record['check_out_utc'] = gmdate('c');
            $record['last_ip'] = getClientIp();
            $store['records'][$index] = $record;
            saveAttendanceStore($store);

            return ['status' => 'checked_out', 'record' => $record];
        }
    }

    return ['status' => 'check_in_required', 'record' => null];
}

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();
}

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'");
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');

$csrfToken = (string) $_SESSION['csrf_token'];
$store = loadDeviceStore();
$storeChanged = false;

$errorMessage = '';
$successMessage = '';
$results = null;
$attendanceHistory = [];
$todayAttendance = null;
$trustedDevices = [];
$resolvedUserId = 'Not assigned yet';
$resolvedDeviceId = 'Not assigned yet';
$emailInput = '';
$showAttendancePage = false;
$autoRecognize = false;
$deviceWarnings = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? '');
    $csrfInput = (string) ($_POST['csrf_token'] ?? '');

    if (!hash_equals($csrfToken, $csrfInput)) {
        $errorMessage = 'Invalid CSRF token.';
        logSecurityEvent('invalid_csrf_token');
    } elseif ($action === 'mark_attendance' || $action === 'mark_checkout') {
        $auth = getTrustedSession();
        if (!is_array($auth)) {
            $auth = resolveTrustedAuthFromCookie($store);
            if (is_array($auth)) {
                $storeChanged = true;
            }
        }

        if (!is_array($auth)) {
            revokeTrustedAccess();
            $errorMessage = 'Trusted device session not found. Re-link this device using its original email only.';
        } else {
            $emailHash = (string) ($auth['email_hash'] ?? '');
            $resolvedUserId = (string) ($auth['user_id'] ?? 'Not assigned yet');
            $resolvedDeviceId = (string) ($auth['device_id'] ?? 'Not assigned yet');
            $attendance = $action === 'mark_attendance'
                ? markCheckIn($emailHash, $resolvedUserId, $resolvedDeviceId)
                : markCheckOut($emailHash, $resolvedUserId, $resolvedDeviceId);
            $attendanceHistory = getAttendanceHistory($resolvedUserId);
            $todayAttendance = getTodayAttendanceRecord($resolvedUserId, $resolvedDeviceId);
            $trustedDevices = isset($store['users'][$emailHash]['devices']) && is_array($store['users'][$emailHash]['devices'])
                ? $store['users'][$emailHash]['devices']
                : [];
            $showAttendancePage = true;

            if ($attendance['status'] === 'checked_in') {
                $successMessage = 'Today check-in was recorded successfully.';
            } elseif ($attendance['status'] === 'already_checked_in') {
                $errorMessage = 'Today check-in has already been recorded from this device.';
            } elseif ($attendance['status'] === 'checked_out') {
                $successMessage = 'Today check-out was recorded successfully.';
            } elseif ($attendance['status'] === 'already_checked_out') {
                $errorMessage = 'Today check-out has already been recorded from this device.';
            } else {
                $errorMessage = 'Check-in must be recorded before check-out.';
            }
        }
    } elseif ($action === 'recognize' || $action === 'auto_recognize') {
        $signals = parseSignals((string) ($_POST['signals'] ?? '{}'));

        if ($signals === null) {
            $errorMessage = 'Invalid device signals.';
        } elseif (($signals['installation_id'] ?? '') === '' || ($signals['installation_id'] ?? '') === 'Unknown') {
            $errorMessage = 'Device installation ID is required for strict device locking.';
        } elseif (!validateSignalsAgainstUserAgent($signals)) {
            $errorMessage = 'Device verification failed because browser signals do not match the request.';
            logSecurityEvent('signals_user_agent_mismatch', ['signals' => $signals]);
        } else {
            $signature = buildDeviceSignature($signals);
            $deviceFingerprint = buildDeviceFingerprint($signals);
            $installationId = (string) ($signals['installation_id'] ?? '');

            if ($action === 'auto_recognize') {
                $token = (string) ($_COOKIE[TRUSTED_DEVICE_COOKIE] ?? '');
                $tokenRow = $token !== '' ? ($store['trusted_tokens'][hashTrustedToken($token)] ?? null) : null;

                if (!is_array($tokenRow)) {
                    revokeTrustedAccess();
                    $errorMessage = 'Automatic device recognition failed. Enter only the email linked to this device.';
                    logSecurityEvent('invalid_trusted_device_token');
                } else {
                    $emailHash = (string) ($tokenRow['email_hash'] ?? '');
                    $deviceId = (string) ($tokenRow['device_id'] ?? '');
                    $userId = (string) ($tokenRow['user_id'] ?? '');
                    $expectedSignature = (string) ($tokenRow['signature'] ?? '');
                    $userRow = $store['users'][$emailHash] ?? null;
                    $deviceRow = is_array($userRow) ? ($userRow['devices'][$deviceId] ?? null) : null;

                    if (!is_array($userRow) || !is_array($deviceRow) || $expectedSignature !== $signature) {
                        revokeTrustedAccess();
                        $errorMessage = 'This browser no longer matches the trusted device.';
                        logSecurityEvent('trusted_device_signature_mismatch', [
                            'signature' => $signature,
                            'expected_signature' => $expectedSignature,
                        ]);
                    } else {
                        $resolvedUserId = $userId;
                        $resolvedDeviceId = $deviceId;
                        $showAttendancePage = true;
                        $trustedDevices = (array) ($userRow['devices'] ?? []);
                        $attendanceHistory = getAttendanceHistory($userId);
                        $todayAttendance = getTodayAttendanceRecord($userId, $deviceId);

                        $storedSignals = (array) ($deviceRow['signals'] ?? []);
                        if (($storedSignals['browser'] ?? '') !== ($signals['browser'] ?? '')) {
                            $deviceWarnings[] = 'Browser warning: current browser is different from the original browser.';
                        }
                        if (($storedSignals['os'] ?? '') !== ($signals['os'] ?? '')) {
                            $deviceWarnings[] = 'Operating system warning: current OS is different from the original OS.';
                        }

                        $store['trusted_tokens'][hashTrustedToken($token)]['last_used_at'] = gmdate('c');
                        $store['users'][$emailHash]['devices'][$deviceId]['last_seen'] = gmdate('c');
                        $store['users'][$emailHash]['devices'][$deviceId]['last_ip'] = getClientIp();
                        $storeChanged = true;
                        storeTrustedSession([
                            'email_hash' => $emailHash,
                            'user_id' => $userId,
                            'device_id' => $deviceId,
                            'signature' => $signature,
                        ]);

                        $results = [
                            'classification' => 'known',
                            'reason' => 'Trusted device verified automatically.',
                            'signals' => $signals,
                        ];
                    }
                }
            } else {
                $emailInput = trim((string) ($_POST['email'] ?? ''));
                $normalizedEmail = normalizeEmail($emailInput);

                if ($normalizedEmail === '') {
                    $errorMessage = 'Email is required.';
                } elseif (strlen($normalizedEmail) > 120) {
                    $errorMessage = 'Email is too long.';
                } elseif (!filter_var($normalizedEmail, FILTER_VALIDATE_EMAIL)) {
                    $errorMessage = 'Invalid email format.';
                } else {
                    $emailHash = hashEmail($normalizedEmail);
                    $existingOwner = $store['device_owner_by_signature'][$signature] ?? null;
                    $existingFingerprintOwner = $store['device_owner_by_fingerprint'][$deviceFingerprint] ?? null;
                    $existingInstallationOwner = $store['device_owner_by_installation'][$installationId] ?? null;
                    $existingUser = $store['users'][$emailHash] ?? null;

                    if (is_array($existingInstallationOwner) && (string) ($existingInstallationOwner['email_hash'] ?? '') !== $emailHash) {
                        $errorMessage = 'This device is already linked to another employee email. You cannot use a new email on the same device.';
                        $resolvedDeviceId = 'Locked to another employee';
                        logSecurityEvent('cross_account_installation_link_attempt', [
                            'installation_id' => $installationId,
                            'attempted_email_hash' => $emailHash,
                            'owner_email_hash' => (string) ($existingInstallationOwner['email_hash'] ?? ''),
                        ]);
                    } elseif (is_array($existingFingerprintOwner) && (string) ($existingFingerprintOwner['email_hash'] ?? '') !== $emailHash) {
                        $errorMessage = 'This device is already linked to another employee email, and a second email cannot be entered from another browser on the same device.';
                        $resolvedDeviceId = 'Locked to another employee';
                        logSecurityEvent('cross_account_device_fingerprint_link_attempt', [
                            'fingerprint' => $deviceFingerprint,
                            'attempted_email_hash' => $emailHash,
                            'owner_email_hash' => (string) ($existingFingerprintOwner['email_hash'] ?? ''),
                        ]);
                    } elseif (is_array($existingOwner) && (string) ($existingOwner['email_hash'] ?? '') !== $emailHash) {
                        $errorMessage = 'This device is linked to a different email, and a second email cannot be registered on it.';
                        $resolvedDeviceId = 'Locked to another email';
                        logSecurityEvent('cross_account_device_link_attempt', [
                            'signature' => $signature,
                            'attempted_email_hash' => $emailHash,
                            'owner_email_hash' => (string) ($existingOwner['email_hash'] ?? ''),
                        ]);
                    } elseif (
                        is_array($existingUser) &&
                        !empty($existingUser['devices']) &&
                        !isset($existingUser['devices_by_signature'][$signature]) &&
                        !(
                            is_array($existingFingerprintOwner) &&
                            (string) ($existingFingerprintOwner['email_hash'] ?? '') === $emailHash &&
                            isset($existingUser['devices'][(string) ($existingFingerprintOwner['device_id'] ?? '')])
                        )
                    ) {
                        $errorMessage = 'This email is already linked to another device and cannot be used on a new device.';
                        $resolvedDeviceId = 'Email linked to another device';
                        logSecurityEvent('second_device_blocked_for_email', [
                            'email_hash' => $emailHash,
                            'signature' => $signature,
                        ]);
                    } else {
                        if (!is_array($existingUser)) {
                            $existingUser = [
                                'user_id' => createUniqueId('usr'),
                                'devices' => [],
                                'devices_by_signature' => [],
                                'registered_at' => gmdate('c'),
                            ];
                        }

                        $deviceId = (string) ($existingUser['devices_by_signature'][$signature] ?? '');
                        if (
                            $deviceId === '' &&
                            is_array($existingFingerprintOwner) &&
                            (string) ($existingFingerprintOwner['email_hash'] ?? '') === $emailHash
                        ) {
                            $deviceId = (string) ($existingFingerprintOwner['device_id'] ?? '');
                        }

                        $classification = 'new';
                        $reason = 'First registration completed. This email is now permanently linked to this device.';

                        if ($deviceId !== '' && isset($existingUser['devices'][$deviceId])) {
                            $classification = 'known';
                            $reason = 'Known device confirmed. This email is still using its original device.';
                            $storedSignals = (array) ($existingUser['devices'][$deviceId]['signals'] ?? []);
                            $score = scoreSignals($signals, $storedSignals);

                            if ($score < 6) {
                                $errorMessage = 'This device changed more than expected and was rejected.';
                                logSecurityEvent('known_device_signal_drift_blocked', [
                                    'email_hash' => $emailHash,
                                    'device_id' => $deviceId,
                                    'signature' => $signature,
                                ]);
                            }
                        } else {
                            $deviceId = createUniqueId('dev');
                        }

                        if ($errorMessage === '') {
                            $firstSeen = isset($existingUser['devices'][$deviceId]['first_seen'])
                                ? (string) $existingUser['devices'][$deviceId]['first_seen']
                                : gmdate('c');

                            $existingUser['devices'][$deviceId] = [
                                'device_id' => $deviceId,
                                'signature' => $signature,
                                'fingerprint' => $deviceFingerprint,
                                'installation_id' => $installationId,
                                'label' => buildDeviceLabel($signals),
                                'signals' => $signals,
                                'first_seen' => $firstSeen,
                                'last_seen' => gmdate('c'),
                                'last_ip' => getClientIp(),
                            ];
                            $existingUser['devices_by_signature'][$signature] = $deviceId;

                            $store['users'][$emailHash] = $existingUser;
                            $ownerEntry = [
                                'email_hash' => $emailHash,
                                'user_id' => (string) $existingUser['user_id'],
                                'device_id' => $deviceId,
                            ];

                            $store['device_owner_by_signature'][$signature] = $ownerEntry;
                            $store['device_owner_by_fingerprint'][$deviceFingerprint] = $ownerEntry;
                            $store['device_owner_by_installation'][$installationId] = $ownerEntry;

                            issueTrustedAccess($store, $emailHash, (string) $existingUser['user_id'], $deviceId, $signature);
                            $storeChanged = true;

                            $resolvedUserId = (string) $existingUser['user_id'];
                            $resolvedDeviceId = $deviceId;
                            $showAttendancePage = true;
                            $trustedDevices = (array) $existingUser['devices'];
                            $attendanceHistory = getAttendanceHistory($resolvedUserId);
                            $todayAttendance = getTodayAttendanceRecord($resolvedUserId, $resolvedDeviceId);
                            $results = [
                                'classification' => $classification,
                                'reason' => $reason,
                                'signals' => $signals,
                            ];
                            $successMessage = $classification === 'new'
                                ? 'This device was linked to this email successfully. From now on, it will open the attendance page directly on the same device.'
                                : 'The linked device was verified successfully and the attendance page is now ready.';
                        }
                    }
                }
            }
        }
    } else {
        $errorMessage = 'Invalid action.';
    }
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    $session = getTrustedSession();
    if (!is_array($session)) {
        $session = resolveTrustedAuthFromCookie($store);
        if (is_array($session)) {
            $storeChanged = true;
        }
    }

    if (is_array($session)) {
        $emailHash = (string) ($session['email_hash'] ?? '');
        $userId = (string) ($session['user_id'] ?? '');
        $deviceId = (string) ($session['device_id'] ?? '');

        if (isset($store['users'][$emailHash]['devices'][$deviceId])) {
            $resolvedUserId = $userId;
            $resolvedDeviceId = $deviceId;
            $showAttendancePage = true;
            $trustedDevices = (array) ($store['users'][$emailHash]['devices'] ?? []);
            $attendanceHistory = getAttendanceHistory($userId);
            $todayAttendance = getTodayAttendanceRecord($userId, $deviceId);
        }
    }

    if (!$showAttendancePage && !empty($_COOKIE[TRUSTED_DEVICE_COOKIE])) {
        $autoRecognize = true;
    }
}

if ($storeChanged) {
    saveDeviceStore($store);
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Device-Locked Attendance</title>
    <style>
        :root {
            --bg: #0f172a;
            --bg-soft: #111827;
            --card: #ffffff;
            --text: #0f172a;
            --muted: #475569;
            --line: #dbe4f0;
            --ok: #166534;
            --ok-bg: #f0fdf4;
            --warn: #92400e;
            --warn-bg: #fffbeb;
            --danger: #991b1b;
            --danger-bg: #fef2f2;
            --accent: #0f766e;
            --accent-2: #0ea5e9;
        }

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            min-height: 100vh;
            font-family: "Segoe UI", Tahoma, sans-serif;
            color: var(--text);
            background:
                radial-gradient(circle at top left, rgba(14, 165, 233, 0.18), transparent 25%),
                radial-gradient(circle at bottom right, rgba(15, 118, 110, 0.2), transparent 25%),
                linear-gradient(135deg, var(--bg) 0%, var(--bg-soft) 100%);
            padding: 20px;
        }

        .wrap {
            width: min(960px, 100%);
            margin: 0 auto;
        }

        .hero,
        .panel {
            background: var(--card);
            border-radius: 22px;
            box-shadow: 0 24px 60px rgba(15, 23, 42, 0.25);
        }

        .hero {
            padding: 28px;
            margin-bottom: 18px;
        }

        .hero h1 {
            margin: 0 0 8px;
            font-size: clamp(28px, 4vw, 42px);
        }

        .hero p {
            margin: 0;
            color: var(--muted);
            line-height: 1.6;
        }

        .panel {
            padding: 22px;
            margin-bottom: 18px;
        }

        .msg {
            border-radius: 14px;
            padding: 14px 16px;
            margin-bottom: 16px;
            line-height: 1.5;
        }

        .msg-success {
            background: var(--ok-bg);
            color: var(--ok);
            border-left: 4px solid var(--ok);
        }

        .msg-error {
            background: var(--danger-bg);
            color: var(--danger);
            border-left: 4px solid var(--danger);
        }

        .msg-info {
            background: #eff6ff;
            color: #1d4ed8;
            border-left: 4px solid var(--accent-2);
        }

        .grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 14px;
        }

        .field {
            display: flex;
            flex-direction: column;
            gap: 8px;
        }

        .field label,
        .meta-label {
            font-weight: 700;
        }

        input {
            width: 100%;
            border: 1px solid var(--line);
            border-radius: 12px;
            padding: 12px 14px;
            font: inherit;
        }

        input:focus {
            outline: 3px solid rgba(14, 165, 233, 0.18);
            border-color: var(--accent-2);
        }

        .readonly {
            border: 1px dashed var(--line);
            border-radius: 12px;
            padding: 12px 14px;
            background: #f8fafc;
            word-break: break-word;
        }

        .actions {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
            margin-top: 16px;
        }

        button {
            border: 0;
            border-radius: 12px;
            padding: 12px 18px;
            font: inherit;
            font-weight: 700;
            cursor: pointer;
        }

        .btn-primary {
            background: linear-gradient(135deg, var(--accent-2), var(--accent));
            color: #fff;
        }

        .btn-secondary {
            background: #e2e8f0;
            color: #0f172a;
        }

        .badge {
            display: inline-block;
            border-radius: 999px;
            padding: 6px 10px;
            font-size: 13px;
            font-weight: 700;
        }

        .badge-known {
            background: #dcfce7;
            color: var(--ok);
        }

        .badge-new {
            background: #fef3c7;
            color: var(--warn);
        }

        .result-grid,
        .history-list {
            margin-top: 14px;
        }

        .result-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 12px;
        }

        .history-item,
        .device-item {
            border: 1px solid var(--line);
            border-radius: 14px;
            background: #f8fafc;
            padding: 14px;
            margin-top: 10px;
        }

        .small {
            color: var(--muted);
            font-size: 14px;
            line-height: 1.5;
        }

        ul.warn-list {
            margin: 14px 0 0;
            color: var(--warn);
        }

        @media (max-width: 760px) {
            .grid,
            .result-grid {
                grid-template-columns: 1fr;
            }
        }
    </style>
</head>
<body>
    <div class="wrap">
        <section class="hero">
            <h1>Device-Locked Attendance</h1>
            <p>Each employee links their email to one device only during first-time setup. After that, the same device opens the attendance page directly for daily check-in and check-out.</p>
        </section>

        <section class="panel">
            <?php if ($successMessage !== ''): ?>
                <div class="msg msg-success"><?= htmlspecialchars($successMessage) ?></div>
            <?php endif; ?>

            <?php if ($errorMessage !== ''): ?>
                <div class="msg msg-error"><?= htmlspecialchars($errorMessage) ?></div>
            <?php endif; ?>

            <?php if ($autoRecognize): ?>
                <div class="msg msg-info">Trusted device detected. Verifying and opening the attendance page automatically.</div>
                <form method="post" id="auto-recognize-form" style="display:none;">
                    <input type="hidden" name="action" value="auto_recognize">
                    <input type="hidden" name="signals" class="signals-field">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                </form>
            <?php endif; ?>

            <?php if (!$showAttendancePage): ?>
                <h2 style="margin-top:0;">First-Time Device Linking</h2>
                <div class="grid">
                    <div class="field">
                        <label for="email">Email</label>
                        <input type="email" id="email" name="email" form="register-form" required maxlength="120" value="<?= htmlspecialchars($emailInput) ?>" placeholder="name@example.com">
                    </div>
                    <div class="field">
                        <div class="meta-label">Important</div>
                        <div class="readonly">Use your work email on this device only. Once this device is linked to your email, no other email can be used on it.</div>
                    </div>
                    <div class="field">
                        <div class="meta-label">Current User ID</div>
                        <div class="readonly"><?= htmlspecialchars($resolvedUserId) ?></div>
                    </div>
                    <div class="field">
                        <div class="meta-label">Device Security</div>
                        <div class="readonly">This device is identified and stored securely in the system database.</div>
                    </div>
                </div>

                <form method="post" id="register-form">
                    <input type="hidden" name="action" value="recognize">
                    <input type="hidden" name="signals" class="signals-field">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                    <div class="actions">
                        <button class="btn-primary" type="submit">Link This Device</button>
                    </div>
                </form>
            <?php else: ?>
                <h2 style="margin-top:0;">Daily Attendance Page</h2>
                <span class="badge badge-known">TRUSTED DEVICE</span>
                <div class="result-grid">
                    <div>
                        <div class="meta-label">User ID</div>
                        <div class="readonly"><?= htmlspecialchars($resolvedUserId) ?></div>
                    </div>
                    <div>
                        <div class="meta-label">Device Security</div>
                        <div class="readonly">Your device is securely linked in the system.</div>
                    </div>
                </div>

                <div class="device-item">
                    <strong>Today Status</strong>
                    <div class="small">Today UTC Date: <?= htmlspecialchars(gmdate('Y-m-d')) ?></div>
                    <div class="small">Check-in Time: <?= htmlspecialchars((string) ($todayAttendance['check_in_utc'] ?? 'Not recorded yet')) ?></div>
                    <div class="small">Check-out Time: <?= htmlspecialchars((string) ($todayAttendance['check_out_utc'] ?? 'Not recorded yet')) ?></div>
                </div>

                <form method="post">
                    <input type="hidden" name="action" value="mark_attendance">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                    <div class="actions">
                        <button class="btn-primary" type="submit" <?= !empty($todayAttendance['check_in_utc']) ? 'disabled' : '' ?>>Record Check-in</button>
                    </div>
                </form>

                <form method="post">
                    <input type="hidden" name="action" value="mark_checkout">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                    <div class="actions" style="margin-top:10px;">
                        <button class="btn-secondary" type="submit" <?= empty($todayAttendance['check_in_utc']) || !empty($todayAttendance['check_out_utc']) ? 'disabled' : '' ?>>Record Check-out</button>
                    </div>
                </form>

                <div class="msg msg-info" style="margin-top:16px;">This device is already linked, so the employee does not need to sign in again. Only use the daily check-in and check-out buttons.</div>
            <?php endif; ?>
        </section>

        <?php if ($results): ?>
            <?php $classification = (string) ($results['classification'] ?? 'new'); ?>
            <section class="panel">
                <h2 style="margin-top:0;">Verification Result</h2>
                <span class="badge <?= $classification === 'known' ? 'badge-known' : 'badge-new' ?>"><?= strtoupper(htmlspecialchars($classification)) ?></span>
                <p><?= htmlspecialchars((string) ($results['reason'] ?? '')) ?></p>

                <?php $signals = (array) ($results['signals'] ?? []); ?>
                <div class="result-grid">
                    <div>
                        <div class="meta-label">Device Name</div>
                        <div class="readonly"><?= htmlspecialchars(buildDeviceLabel($signals)) ?></div>
                    </div>
                    <div>
                        <div class="meta-label">Approximate Location</div>
                        <div class="readonly"><?= htmlspecialchars(ipPattern((string) ($signals['ip'] ?? ''))) ?></div>
                    </div>
                    <div>
                        <div class="meta-label">Browser</div>
                        <div class="readonly"><?= htmlspecialchars((string) ($signals['browser'] ?? 'Unknown')) ?></div>
                    </div>
                    <div>
                        <div class="meta-label">Operating System</div>
                        <div class="readonly"><?= htmlspecialchars((string) ($signals['os'] ?? 'Unknown')) ?></div>
                    </div>
                    <div>
                        <div class="meta-label">Installation ID</div>
                        <div class="readonly"><?= htmlspecialchars((string) ($signals['installation_id'] ?? 'Unknown')) ?></div>
                    </div>
                </div>

                <?php if (!empty($deviceWarnings)): ?>
                    <ul class="warn-list">
                        <?php foreach ($deviceWarnings as $warning): ?>
                            <li><?= htmlspecialchars($warning) ?></li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </section>
        <?php endif; ?>

        <?php if ($showAttendancePage && !empty($attendanceHistory)): ?>
            <section class="panel">
                <h2 style="margin-top:0;">Attendance History</h2>
                <div class="history-list">
                    <?php foreach ($attendanceHistory as $row): ?>
                        <div class="history-item">
                            <strong><?= htmlspecialchars((string) ($row['date_utc'] ?? 'Unknown')) ?></strong>
                            <div class="small">Check-in: <?= htmlspecialchars((string) ($row['check_in_utc'] ?? 'Not recorded')) ?></div>
                            <div class="small">Check-out: <?= htmlspecialchars((string) ($row['check_out_utc'] ?? 'Not recorded')) ?></div>
                            <div class="small">IP Pattern: <?= htmlspecialchars(ipPattern((string) ($row['ip'] ?? ''))) ?></div>
                        </div>
                    <?php endforeach; ?>
                </div>
            </section>
        <?php endif; ?>

        <?php if (!empty($trustedDevices)): ?>
            <section class="panel">
                <h2 style="margin-top:0;">Linked Device</h2>
                <?php foreach ($trustedDevices as $device): ?>
                    <?php if (!is_array($device)) { continue; } ?>
                    <div class="device-item">
                        <strong><?= htmlspecialchars((string) ($device['label'] ?? 'Unknown Device')) ?></strong>
                        <div class="small">First Seen: <?= htmlspecialchars((string) ($device['first_seen'] ?? 'Unknown')) ?></div>
                        <div class="small">Last Seen: <?= htmlspecialchars((string) ($device['last_seen'] ?? 'Unknown')) ?></div>
                        <div class="small">Approximate Location: <?= htmlspecialchars(ipPattern((string) ($device['last_ip'] ?? ''))) ?></div>
                    </div>
                <?php endforeach; ?>
            </section>
        <?php endif; ?>
    </div>

    <script>
        (function () {
            function inferDeviceType() {
                var ua = navigator.userAgent || "";
                if (/ipad|tablet/i.test(ua)) return "Tablet";
                if (/mobi|android|iphone/i.test(ua)) return "Mobile";
                return "Desktop";
            }

            function inferBrowser() {
                var ua = navigator.userAgent || "";
                if (/Edg\//.test(ua)) return "Edge";
                if (/OPR\//.test(ua)) return "Opera";
                if (/Chrome\//.test(ua)) return "Chrome";
                if (/Firefox\//.test(ua)) return "Firefox";
                if (/Safari\//.test(ua) && !/Chrome\//.test(ua)) return "Safari";
                return "Unknown Browser";
            }

            function inferOs() {
                var ua = navigator.userAgent || "";
                if (/Windows/i.test(ua)) return "Windows";
                if (/Mac OS X/i.test(ua)) return "macOS";
                if (/Android/i.test(ua)) return "Android";
                if (/iPhone|iPad/i.test(ua)) return "iOS";
                if (/Linux/i.test(ua)) return "Linux";
                return "Unknown OS";
            }

            function getInstallationId() {
                var key = "employee_device_installation_id";
                var current = localStorage.getItem(key);
                if (current) return current;

                var fresh = "inst_" + Date.now().toString(36) + "_" + Math.random().toString(36).slice(2, 12);
                localStorage.setItem(key, fresh);
                return fresh;
            }

            function updateSignals() {
                var signals = {
                    browser: inferBrowser(),
                    os: inferOs(),
                    device_type: inferDeviceType(),
                    screen: window.screen ? window.screen.width + "x" + window.screen.height : "Unknown",
                    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "Unknown",
                    language: navigator.language || "Unknown",
                    platform: navigator.platform || "Unknown",
                    device_pixel_ratio: window.devicePixelRatio ? String(window.devicePixelRatio) : "Unknown",
                    hardware_concurrency: navigator.hardwareConcurrency ? String(navigator.hardwareConcurrency) : "Unknown",
                    max_touch_points: navigator.maxTouchPoints ? String(navigator.maxTouchPoints) : "Unknown",
                    installation_id: getInstallationId()
                };

                document.querySelectorAll(".signals-field").forEach(function (field) {
                    field.value = JSON.stringify(signals);
                });
            }

            updateSignals();

            var autoForm = document.getElementById("auto-recognize-form");
            if (autoForm) {
                autoForm.submit();
            }
        })();
    </script>
</body>
</html>
