<?php
declare(strict_types=1);

function getClientIp(): string
{
    $keys = [
        'HTTP_CF_CONNECTING_IP',
        'HTTP_CLIENT_IP',
        'HTTP_X_FORWARDED_FOR',
        'REMOTE_ADDR',
    ];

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

function normalizeAccountKey(string $raw): string
{
    return strtolower(trim($raw));
}

function loadStore(string $path): array
{
    if (!file_exists($path)) {
        return ['accounts' => [], 'global_signature_map' => [], 'device_ownership' => []];
    }

    $json = file_get_contents($path);
    if ($json === false || $json === '') {
        return ['accounts' => [], 'global_signature_map' => [], 'device_ownership' => []];
    }

    $data = json_decode($json, true);
    if (!is_array($data)) {
        return ['accounts' => [], 'global_signature_map' => [], 'device_ownership' => []];
    }

    if (!isset($data['accounts']) || !is_array($data['accounts'])) {
        $data['accounts'] = [];
    }
    if (!isset($data['global_signature_map']) || !is_array($data['global_signature_map'])) {
        $data['global_signature_map'] = [];
    }
    if (!isset($data['device_ownership']) || !is_array($data['device_ownership'])) {
        $data['device_ownership'] = [];
    }

    return $data;
}

function saveStore(string $path, array $store): void
{
    $fp = fopen($path, 'c+');
    if ($fp === false) {
        return;
    }

    if (flock($fp, LOCK_EX)) {
        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        fflush($fp);
        flock($fp, LOCK_UN);
    }

    fclose($fp);
}

function getAccountHashSecret(): string
{
    $fromEnv = (string) getenv('DEVICE_ACCOUNT_HMAC_SECRET');
    if ($fromEnv !== '' && strlen($fromEnv) >= 32) {
        return $fromEnv;
    }

    return 'change-this-default-secret-in-production-please-32+';
}

function hashAccountKey(string $accountKey, string $secret): string
{
    return hash_hmac('sha256', $accountKey, $secret);
}

function migrateStoreAccountKeys(array $store, string $secret): array
{
    $accounts = (array) ($store['accounts'] ?? []);
    $migrated = [];

    foreach ($accounts as $key => $data) {
        $normalizedKey = normalizeAccountKey((string) $key);
        $isHashed = (bool) preg_match('/^[a-f0-9]{64}$/', $normalizedKey);
        $targetKey = $isHashed ? $normalizedKey : hashAccountKey($normalizedKey, $secret);

        if (!isset($migrated[$targetKey])) {
            $migrated[$targetKey] = $data;
            continue;
        }

        $existingDevices = (array) ($migrated[$targetKey]['devices'] ?? []);
        $incomingDevices = (array) ($data['devices'] ?? []);
        $migrated[$targetKey]['devices'] = $existingDevices + $incomingDevices;

        if (empty($migrated[$targetKey]['user_id']) && !empty($data['user_id'])) {
            $migrated[$targetKey]['user_id'] = $data['user_id'];
        }
    }

    $store['accounts'] = $migrated;
    return $store;
}

function logSecurityEvent(string $path, string $eventType, array $details = []): void
{
    $entry = [
        'timestamp_utc' => gmdate('c'),
        'event_type' => $eventType,
        'ip' => getClientIp(),
        'user_agent' => (string) ($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown'),
        'details' => $details,
    ];

    $line = json_encode($entry, JSON_UNESCAPED_SLASHES) . PHP_EOL;
    file_put_contents($path, $line, FILE_APPEND | LOCK_EX);
}

function enforceRateLimit(string $path, string $ip, int $maxAttempts, int $windowSeconds): array
{
    $now = time();
    $key = $ip !== '' ? $ip : 'unknown';
    $fp = fopen($path, 'c+');
    if ($fp === false) {
        return ['allowed' => true, 'retry_after' => 0];
    }

    $allowed = true;
    $retryAfter = 0;

    if (flock($fp, LOCK_EX)) {
        $raw = stream_get_contents($fp);
        $data = json_decode($raw !== false ? $raw : '', true);
        if (!is_array($data)) {
            $data = [];
        }

        $records = (array) ($data[$key] ?? []);
        $fresh = [];
        foreach ($records as $timestamp) {
            $ts = (int) $timestamp;
            if (($now - $ts) < $windowSeconds) {
                $fresh[] = $ts;
            }
        }

        if (count($fresh) >= $maxAttempts) {
            $allowed = false;
            sort($fresh);
            $oldest = (int) ($fresh[0] ?? $now);
            $retryAfter = max(1, $windowSeconds - ($now - $oldest));
        } else {
            $fresh[] = $now;
        }

        $data[$key] = $fresh;
        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        fflush($fp);
        flock($fp, LOCK_UN);
    }

    fclose($fp);
    return ['allowed' => $allowed, 'retry_after' => $retryAfter];
}

function validateSignalsAgainstUserAgent(array $signals, string $ua): array
{
    $expected = [
        'browser' => detectBrowser($ua),
        'os' => detectOs($ua),
        'device_type' => detectDeviceType($ua),
    ];

    $mismatches = [];
    foreach ($expected as $field => $expectedValue) {
        $actualValue = (string) ($signals[$field] ?? 'Unknown');
        if (
            stripos($actualValue, 'Unknown') !== 0 &&
            stripos($expectedValue, 'Unknown') !== 0 &&
            strtolower($actualValue) !== strtolower($expectedValue)
        ) {
            $mismatches[$field] = [
                'expected' => $expectedValue,
                'actual' => $actualValue,
            ];
        }
    }

    return [
        'is_valid' => count($mismatches) === 0,
        'mismatches' => $mismatches,
    ];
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

function parseSignals(array $inputSignals, string $ua): array
{
    $browser = trim((string) ($inputSignals['browser'] ?? ''));
    $os = trim((string) ($inputSignals['os'] ?? ''));
    $deviceType = trim((string) ($inputSignals['device_type'] ?? ''));

    return [
        'browser' => $browser !== '' ? $browser : detectBrowser($ua),
        'os' => $os !== '' ? $os : detectOs($ua),
        'device_type' => $deviceType !== '' ? $deviceType : detectDeviceType($ua),
        'screen' => trim((string) ($inputSignals['screen'] ?? 'Unknown')),
        'timezone' => trim((string) ($inputSignals['timezone'] ?? 'Unknown')),
        'language' => trim((string) ($inputSignals['language'] ?? 'Unknown')),
        'ip' => getClientIp(),
    ];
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

function validateAndNormalizeSignals(mixed $decoded): ?array
{
    if (!is_array($decoded)) {
        return null;
    }

    return [
        'browser' => cleanSignalValue($decoded['browser'] ?? '', 40),
        'os' => cleanSignalValue($decoded['os'] ?? '', 40),
        'device_type' => cleanSignalValue($decoded['device_type'] ?? '', 20),
        'screen' => cleanSignalValue($decoded['screen'] ?? '', 40),
        'timezone' => cleanSignalValue($decoded['timezone'] ?? '', 60),
        'language' => cleanSignalValue($decoded['language'] ?? '', 20),
    ];
}

function rebuildOwnershipMap(array $accounts): array
{
    $ownership = [];
    foreach ($accounts as $accountKey => $accountData) {
        $userId = (string) ($accountData['user_id'] ?? '');
        $devices = (array) ($accountData['devices'] ?? []);

        foreach ($devices as $deviceId => $deviceData) {
            $signature = (string) ($deviceData['signature'] ?? '');
            if ($signature === '' || isset($ownership[$signature])) {
                continue;
            }

            $ownership[$signature] = [
                'account_key' => (string) $accountKey,
                'user_id' => $userId,
                'device_id' => (string) $deviceId,
            ];
        }
    }

    return $ownership;
}

function scoreSignalSimilarity(array $candidate, array $stored): int
{
    $score = 0;
    $weights = [
        'os' => 3,
        'device_type' => 2,
        'screen' => 2,
        'timezone' => 1,
        'language' => 1,
        'browser' => 1,
    ];

    foreach ($weights as $field => $weight) {
        if (($candidate[$field] ?? '') !== '' && ($candidate[$field] ?? '') === ($stored[$field] ?? null)) {
            $score += $weight;
        }
    }

    return $score;
}

function buildCrossBrowserSignature(array $signals): string
{
    $payload = strtolower(
        implode('|', [
            (string) ($signals['os'] ?? ''),
            (string) ($signals['device_type'] ?? ''),
            (string) ($signals['screen'] ?? ''),
            (string) ($signals['timezone'] ?? ''),
            (string) ($signals['language'] ?? ''),
        ])
    );

    return hash('sha256', $payload);
}

function ipPattern(string $ip): string
{
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return 'Unavailable';
    }

    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $packed = inet_pton($ip);
        if ($packed === false) {
            return 'Unavailable';
        }

        $parts = unpack('n8', $packed);
        if (!is_array($parts)) {
            return 'Unavailable';
        }

        return sprintf(
            '%x:%x:%x:%x:*:*:*:*',
            (int) ($parts[1] ?? 0),
            (int) ($parts[2] ?? 0),
            (int) ($parts[3] ?? 0),
            (int) ($parts[4] ?? 0)
        );
    }

    $parts = explode('.', $ip);
    if (count($parts) === 4) {
        return $parts[0] . '.' . $parts[1] . '.*.*';
    }

    return 'Unavailable';
}

function buildDeviceLabel(array $signals): string
{
    return ($signals['browser'] ?? 'Unknown Browser') . ' on ' . ($signals['os'] ?? 'Unknown OS');
}

function idExists(array $store, string $kind, string $id): bool
{
    foreach ((array) ($store['accounts'] ?? []) as $accountData) {
        if ($kind === 'user' && (string) ($accountData['user_id'] ?? '') === $id) {
            return true;
        }

        if ($kind === 'device' && isset($accountData['devices'][$id])) {
            return true;
        }
    }

    return false;
}

function generateUniqueId(array $store, string $prefix, string $kind): string
{
    do {
        try {
            $id = $prefix . '_' . bin2hex(random_bytes(10));
        } catch (Throwable $e) {
            $id = $prefix . '_' . hash('sha256', uniqid((string) mt_rand(), true) . microtime(true));
            $id = substr($id, 0, strlen($prefix) + 1 + 20);
        }
    } while (idExists($store, $kind, $id));

    return $id;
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
    try {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    } catch (Throwable $e) {
        $_SESSION['csrf_token'] = hash('sha256', uniqid((string) mt_rand(), true) . microtime(true));
    }
}
$csrfToken = (string) $_SESSION['csrf_token'];

header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'");
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');

$storePath = __DIR__ . '/.device_recognition_store.json';
$rateLimitPath = __DIR__ . '/.rate_limit_store.json';
$securityLogPath = __DIR__ . '/security.log';
$accountHashSecret = getAccountHashSecret();
$results = null;
$trustedDevices = [];
$accountInput = '';
$resolvedUserId = 'Not assigned yet';
$resolvedDeviceId = 'Not assigned yet';
$errorMessage = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $clientIp = getClientIp();
    $rateLimit = enforceRateLimit($rateLimitPath, $clientIp, 5, 60);
    if (!$rateLimit['allowed']) {
        $errorMessage = 'Too many requests. Please try again in ' . (int) $rateLimit['retry_after'] . ' seconds.';
        logSecurityEvent($securityLogPath, 'rate_limit_exceeded', [
            'retry_after_seconds' => (int) $rateLimit['retry_after'],
            'ip' => $clientIp,
        ]);
    }

    $action = (string) ($_POST['action'] ?? 'recognize');
    $accountInput = trim((string) ($_POST['account_key'] ?? ''));
    $accountEmail = normalizeAccountKey($accountInput);
    $accountKey = hashAccountKey($accountEmail, $accountHashSecret);
    $csrfInput = (string) ($_POST['csrf_token'] ?? '');

    if ($errorMessage !== '') {
        // Stop processing when rate limit is exceeded.
    } elseif (!hash_equals($csrfToken, $csrfInput)) {
        $errorMessage = 'Invalid CSRF token.';
        logSecurityEvent($securityLogPath, 'invalid_csrf_token', []);
    } elseif ($action !== 'recognize') {
        $errorMessage = 'Invalid action.';
    } elseif ($accountInput === '') {
        $errorMessage = 'Account key is required.';
    } elseif (strlen($accountInput) > 120) {
        $errorMessage = 'Account key is too long.';
    } elseif (!filter_var($accountInput, FILTER_VALIDATE_EMAIL)) {
        $errorMessage = 'Invalid email address.';
    } else {
        $signalsRaw = trim((string) ($_POST['signals'] ?? '{}'));
        if (strlen($signalsRaw) > 4096) {
            $errorMessage = 'Invalid device signals.';
        } else {
            $parsedSignalsInput = validateAndNormalizeSignals(json_decode($signalsRaw, true));
        }

        if (!isset($parsedSignalsInput) || !is_array($parsedSignalsInput)) {
            $errorMessage = 'Invalid device signals.';
        } else {
            $ua = (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');
            $signals = parseSignals($parsedSignalsInput, $ua);
            $signature = buildCrossBrowserSignature($signals);
            $uaValidation = validateSignalsAgainstUserAgent($signals, $ua);
            $forceSuspiciousByUa = !$uaValidation['is_valid'];

            $classification = 'new';
            $confidence = 'low';
            $reason = 'This account has not seen this device before.';
            $stepUpRequired = true;

            $store = loadStore($storePath);
            $store = migrateStoreAccountKeys($store, $accountHashSecret);
            $store['device_ownership'] = rebuildOwnershipMap((array) ($store['accounts'] ?? []));
            $globalSignatureMap = (array) ($store['global_signature_map'] ?? []);
            $ownershipMap = (array) ($store['device_ownership'] ?? []);

            if ($accountKey !== '') {
                if (!isset($store['accounts'][$accountKey])) {
                    $store['accounts'][$accountKey] = [
                        'user_id' => generateUniqueId($store, 'usr', 'user'),
                        'devices' => [],
                    ];
                }

                if (!isset($store['accounts'][$accountKey]['user_id'])) {
                    $store['accounts'][$accountKey]['user_id'] = generateUniqueId($store, 'usr', 'user');
                }
                if (!isset($store['accounts'][$accountKey]['devices']) || !is_array($store['accounts'][$accountKey]['devices'])) {
                    $store['accounts'][$accountKey]['devices'] = [];
                }

                $resolvedUserId = (string) $store['accounts'][$accountKey]['user_id'];
                $devices = (array) $store['accounts'][$accountKey]['devices'];
                $existingDeviceId = (string) ($globalSignatureMap[$signature] ?? '');
                $deviceOwner = $ownershipMap[$signature] ?? null;

                if (is_array($deviceOwner) && (string) ($deviceOwner['account_key'] ?? '') !== $accountKey) {
                    $classification = 'suspicious';
                    $confidence = 'high';
                    $reason = 'Blocked: this device is already linked to another user and cannot be reassigned.';
                    $stepUpRequired = true;
                    $resolvedDeviceId = 'Locked to another user';
                    logSecurityEvent($securityLogPath, 'cross_account_device_link_attempt', [
                        'signature' => $signature,
                        'attempted_account_hash' => $accountKey,
                        'owner_account_hash' => (string) ($deviceOwner['account_key'] ?? ''),
                    ]);
                } elseif ($existingDeviceId !== '' && isset($devices[$existingDeviceId])) {
                    $storedSignals = (array) ($devices[$existingDeviceId]['signals'] ?? []);
                    $matchScore = scoreSignalSimilarity($signals, $storedSignals);

                    $classification = $matchScore >= 6 ? 'known' : 'suspicious';
                    $confidence = $matchScore >= 8 ? 'high' : 'medium';
                    $reason = $matchScore >= 6
                        ? 'Known device: this device remains linked to the same USER ID and DEVICE ID.'
                        : 'Suspicious device: same DEVICE ID but signals changed more than expected.';
                    $stepUpRequired = $classification !== 'known';

                    $store['accounts'][$accountKey]['devices'][$existingDeviceId] = [
                        'first_seen' => (string) ($devices[$existingDeviceId]['first_seen'] ?? gmdate('c')),
                        'last_seen' => gmdate('c'),
                        'last_ip' => getClientIp(),
                        'label' => buildDeviceLabel($signals),
                        'signals' => $signals,
                        'signature' => $signature,
                        'latest_classification' => $classification,
                    ];

                    $store['global_signature_map'][$signature] = $existingDeviceId;
                    $store['device_ownership'][$signature] = [
                        'account_key' => $accountKey,
                        'user_id' => $resolvedUserId,
                        'device_id' => $existingDeviceId,
                    ];
                    $resolvedDeviceId = $existingDeviceId;
                } elseif (is_array($deviceOwner) && (string) ($deviceOwner['account_key'] ?? '') === $accountKey) {
                    $ownedDeviceId = (string) ($deviceOwner['device_id'] ?? '');
                    if ($ownedDeviceId === '') {
                        $ownedDeviceId = generateUniqueId($store, 'dev', 'device');
                    }

                    $firstSeen = gmdate('c');
                    if (isset($devices[$ownedDeviceId]['first_seen'])) {
                        $firstSeen = (string) $devices[$ownedDeviceId]['first_seen'];
                    }

                    $store['accounts'][$accountKey]['devices'][$ownedDeviceId] = [
                        'first_seen' => $firstSeen,
                        'last_seen' => gmdate('c'),
                        'last_ip' => getClientIp(),
                        'label' => buildDeviceLabel($signals),
                        'signals' => $signals,
                        'signature' => $signature,
                        'latest_classification' => 'known',
                    ];
                    $store['global_signature_map'][$signature] = $ownedDeviceId;
                    $store['device_ownership'][$signature] = [
                        'account_key' => $accountKey,
                        'user_id' => $resolvedUserId,
                        'device_id' => $ownedDeviceId,
                    ];

                    $resolvedDeviceId = $ownedDeviceId;
                    $classification = 'known';
                    $confidence = 'high';
                    $reason = 'Known device: immutable mapping restored for this account.';
                    $stepUpRequired = false;
                } else {
                    $newDeviceId = generateUniqueId($store, 'dev', 'device');
                    $store['global_signature_map'][$signature] = $newDeviceId;
                    $store['device_ownership'][$signature] = [
                        'account_key' => $accountKey,
                        'user_id' => $resolvedUserId,
                        'device_id' => $newDeviceId,
                    ];
                    $store['accounts'][$accountKey]['devices'][$newDeviceId] = [
                        'first_seen' => gmdate('c'),
                        'last_seen' => gmdate('c'),
                        'last_ip' => getClientIp(),
                        'label' => buildDeviceLabel($signals),
                        'signals' => $signals,
                        'signature' => $signature,
                        'latest_classification' => 'new',
                    ];

                    $resolvedDeviceId = $newDeviceId;
                    $classification = 'new';
                    $confidence = 'high';
                    $reason = 'New device registered and permanently linked to this user.';
                    $stepUpRequired = true;
                }

                if ($forceSuspiciousByUa) {
                    $classification = 'suspicious';
                    $confidence = 'high';
                    $reason = 'Suspicious: signals sent by browser do not match HTTP_USER_AGENT.';
                    $stepUpRequired = true;
                    logSecurityEvent($securityLogPath, 'signals_user_agent_mismatch', [
                        'account_hash' => $accountKey,
                        'signature' => $signature,
                        'mismatches' => $uaValidation['mismatches'],
                    ]);
                }

                if ($classification === 'suspicious') {
                    logSecurityEvent($securityLogPath, 'suspicious_attempt', [
                        'account_hash' => $accountKey,
                        'signature' => $signature,
                        'reason' => $reason,
                        'device_id' => $resolvedDeviceId,
                    ]);
                }

                saveStore($storePath, $store);
                $trustedDevices = (array) ($store['accounts'][$accountKey]['devices'] ?? []);
            }

            $results = [
                'action' => $action,
                'account_key' => $accountKey,
                'user_id' => $resolvedUserId,
                'device_id' => $resolvedDeviceId,
                'classification' => $classification,
                'confidence' => $confidence,
                'reason' => $reason,
                'signals' => $signals,
                'step_up_required' => $stepUpRequired,
                'step_up_message' => $stepUpRequired
                    ? 'Step-up verification required: send a one-time code by email or SMS before sensitive actions.'
                    : 'No additional challenge required for this session.',
            ];
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Secure Device Recognition</title>
    <style>
        :root {
            --bg-1: #0b132b;
            --bg-2: #1c2541;
            --accent: #ffd166;
            --accent-2: #2ec4b6;
            --surface: #f7f7ff;
            --ink: #0f172a;
            --muted: #475569;
            --danger: #b91c1c;
            --ok: #166534;
        }

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            min-height: 100vh;
            font-family: "Space Grotesk", "Avenir Next", "Segoe UI", sans-serif;
            color: var(--ink);
            background:
                radial-gradient(circle at 15% 20%, rgba(255, 209, 102, 0.25), transparent 35%),
                radial-gradient(circle at 88% 12%, rgba(46, 196, 182, 0.18), transparent 30%),
                linear-gradient(140deg, var(--bg-1) 0%, var(--bg-2) 50%, #3a506b 100%);
            padding: 20px;
            display: flex;
            justify-content: center;
            align-items: flex-start;
        }

        .shell {
            width: min(980px, 100%);
            margin: 20px 0;
            border-radius: 22px;
            background: var(--surface);
            box-shadow: 0 28px 80px rgba(3, 7, 18, 0.4);
            overflow: hidden;
            animation: floatIn 500ms ease-out;
        }

        .hero {
            padding: 32px 26px;
            color: #f8fafc;
            background: linear-gradient(120deg, rgba(2, 6, 23, 0.9), rgba(12, 74, 110, 0.8));
            position: relative;
        }

        .hero::after {
            content: "";
            position: absolute;
            right: -60px;
            top: -60px;
            width: 220px;
            height: 220px;
            border-radius: 50%;
            background: rgba(255, 209, 102, 0.18);
            filter: blur(2px);
        }

        h1 {
            margin: 0 0 10px;
            font-size: clamp(26px, 4vw, 42px);
            line-height: 1.12;
            letter-spacing: -0.03em;
        }

        .tagline {
            margin: 0;
            max-width: 760px;
            color: rgba(248, 250, 252, 0.9);
            line-height: 1.6;
            font-size: 16px;
        }

        .content {
            padding: 24px;
        }

        .notice {
            border-left: 4px solid var(--accent-2);
            background: #ecfeff;
            color: #083344;
            border-radius: 12px;
            padding: 14px 16px;
            margin: 0 0 22px;
        }

        .error {
            border-left: 4px solid var(--danger);
            background: #fef2f2;
            color: #991b1b;
            border-radius: 12px;
            padding: 14px 16px;
            margin: 0 0 22px;
        }

        .grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 14px;
        }

        .field {
            display: flex;
            flex-direction: column;
            gap: 7px;
        }

        .field label {
            font-weight: 700;
            color: #1e293b;
        }

        .field input {
            border: 1px solid #cbd5e1;
            border-radius: 11px;
            padding: 12px 14px;
            font: inherit;
            background: #ffffff;
        }

        .field input:focus {
            outline: 3px solid rgba(46, 196, 182, 0.25);
            border-color: #0f766e;
        }

        .readonly-box {
            border: 1px dashed #cbd5e1;
            border-radius: 11px;
            padding: 10px 12px;
            background: #f8fafc;
            font-weight: 700;
            word-break: break-all;
        }

        .actions {
            margin-top: 16px;
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
        }

        .btn {
            border: 0;
            border-radius: 12px;
            padding: 12px 18px;
            font: inherit;
            font-weight: 700;
            cursor: pointer;
            transition: transform 160ms ease, box-shadow 180ms ease;
        }

        .btn-primary {
            background: linear-gradient(135deg, #0ea5e9, #0f766e);
            color: #f8fafc;
            box-shadow: 0 8px 22px rgba(15, 118, 110, 0.35);
        }

        .btn-danger {
            background: #7f1d1d;
            color: #fef2f2;
        }

        .btn:hover {
            transform: translateY(-2px);
        }

        .panel {
            margin-top: 24px;
            border: 1px solid #e2e8f0;
            border-radius: 14px;
            padding: 16px;
            background: #ffffff;
            animation: reveal 300ms ease-out;
        }

        .badge {
            display: inline-flex;
            align-items: center;
            border-radius: 999px;
            padding: 5px 11px;
            font-weight: 700;
            letter-spacing: 0.01em;
            font-size: 13px;
        }

        .badge-known {
            background: #dcfce7;
            color: var(--ok);
        }

        .badge-new {
            background: #fef3c7;
            color: #92400e;
        }

        .badge-suspicious {
            background: #fee2e2;
            color: var(--danger);
        }

        .result-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 10px 14px;
            margin-top: 12px;
        }

        .key {
            color: var(--muted);
            font-size: 13px;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            font-weight: 700;
        }

        .value {
            margin-top: 2px;
            word-break: break-word;
        }

        .stepup {
            margin-top: 14px;
            padding: 12px;
            border-radius: 10px;
            border: 1px solid #fcd34d;
            background: #fffbeb;
        }

        .manual-note {
            margin-top: 12px;
            border: 1px solid #bae6fd;
            border-radius: 10px;
            background: #eff6ff;
            padding: 10px 12px;
        }

        .trusted-list {
            margin: 12px 0 0;
            padding: 0;
            list-style: none;
            display: grid;
            gap: 10px;
        }

        .trusted-item {
            border: 1px solid #dbeafe;
            background: #f8fafc;
            border-radius: 12px;
            padding: 12px;
        }

        .small {
            color: var(--muted);
            font-size: 14px;
        }

        .footer-notes {
            margin-top: 24px;
            padding-top: 16px;
            border-top: 1px dashed #cbd5e1;
            color: #334155;
            line-height: 1.6;
        }

        @keyframes reveal {
            from {
                opacity: 0;
                transform: translateY(6px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }

        @keyframes floatIn {
            from {
                opacity: 0;
                transform: translateY(14px) scale(0.99);
            }
            to {
                opacity: 1;
                transform: translateY(0) scale(1);
            }
        }

        @media (max-width: 760px) {
            .content {
                padding: 18px;
            }

            .grid,
            .result-grid {
                grid-template-columns: 1fr;
            }
        }
    </style>
</head>
<body>
    <main class="shell">
        <section class="hero">
            <h1>Secure Device Recognition</h1>
            <p class="tagline">
                We recognize your device using secure, privacy-friendly methods.
                USER ID and DEVICE ID are server-issued, unique, and immutable for each registered device.
            </p>
        </section>

        <section class="content">
            <p class="notice">
                Privacy promise: no MAC addresses, IMEI numbers, or hardware serial numbers are collected or accessed.
                Device recognition is used only for account security and fraud prevention.
            </p>

            <?php if ($errorMessage !== ''): ?>
                <p class="error">
                    <?= htmlspecialchars($errorMessage) ?>
                </p>
            <?php endif; ?>

            <form method="post" id="device-form">
                <div class="grid">
                    <div class="field">
                        <label for="account_key">Account Key (login identifier)</label>
                        <input
                            type="text"
                            id="account_key"
                            name="account_key"
                            required
                            maxlength="120"
                            value="<?= htmlspecialchars($accountInput) ?>"
                            placeholder="name@example.com"
                        >
                    </div>
                    <div class="field">
                        <label>Current USER ID</label>
                        <div class="readonly-box" id="user-id-box"><?= htmlspecialchars($resolvedUserId) ?></div>
                    </div>
                    <div class="field">
                        <label>Current DEVICE ID</label>
                        <div class="readonly-box" id="device-id-box"><?= htmlspecialchars($resolvedDeviceId) ?></div>
                    </div>
                    <div class="field">
                        <label>Cross-Browser Stability</label>
                        <div class="readonly-box">Same account + same device signature keeps same IDs across browsers.</div>
                    </div>
                </div>

                <input type="hidden" name="signals" id="signals">
                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">

                <div class="actions">
                    <button class="btn btn-primary" type="submit" name="action" value="recognize">Recognize This Device</button>
                </div>
            </form>

            <?php if ($results): ?>
                <?php
                    $cls = (string) $results['classification'];
                    $badgeClass = $cls === 'known' ? 'badge-known' : ($cls === 'suspicious' ? 'badge-suspicious' : 'badge-new');
                    $signals = (array) $results['signals'];
                ?>
                <section class="panel">
                    <h2 style="margin: 0 0 8px;">Recognition Result</h2>
                    <span class="badge <?= $badgeClass ?>"><?= strtoupper($cls) ?> DEVICE</span>
                    <p style="margin: 10px 0 0;"><?= htmlspecialchars((string) $results['reason']) ?></p>

                    <div class="result-grid">
                        <div>
                            <div class="key">Action</div>
                            <div class="value"><?= htmlspecialchars((string) $results['action']) ?></div>
                        </div>
                        <div>
                            <div class="key">Confidence</div>
                            <div class="value"><?= htmlspecialchars(strtoupper((string) $results['confidence'])) ?></div>
                        </div>
                        <div>
                            <div class="key">USER ID</div>
                            <div class="value"><?= htmlspecialchars((string) $results['user_id']) ?></div>
                        </div>
                        <div>
                            <div class="key">DEVICE ID</div>
                            <div class="value"><?= htmlspecialchars((string) $results['device_id']) ?></div>
                        </div>
                        <div>
                            <div class="key">Device Name</div>
                            <div class="value"><?= htmlspecialchars(buildDeviceLabel($signals)) ?></div>
                        </div>
                        <div>
                            <div class="key">Approximate Location</div>
                            <div class="value">IP pattern <?= htmlspecialchars(ipPattern((string) ($signals['ip'] ?? ''))) ?></div>
                        </div>
                        <div>
                            <div class="key">Device Type</div>
                            <div class="value"><?= htmlspecialchars((string) ($signals['device_type'] ?? 'Unknown')) ?></div>
                        </div>
                        <div>
                            <div class="key">Screen</div>
                            <div class="value"><?= htmlspecialchars((string) ($signals['screen'] ?? 'Unknown')) ?></div>
                        </div>
                    </div>

                    <div class="stepup">
                        <?= htmlspecialchars((string) $results['step_up_message']) ?>
                    </div>

                </section>
            <?php endif; ?>

            <?php if (!empty($trustedDevices)): ?>
                <section class="panel">
                    <h2 style="margin: 0 0 8px;">Trusted Devices</h2>
                    <p class="small" style="margin-top: 0;">Manage and monitor devices linked to this account.</p>
                    <ul class="trusted-list">
                        <?php foreach ($trustedDevices as $trustedId => $trusted): ?>
                            <?php $trustedSignals = (array) ($trusted['signals'] ?? []); ?>
                            <li class="trusted-item">
                                <strong><?= htmlspecialchars((string) ($trusted['label'] ?? 'Unknown Device')) ?></strong>
                                <div class="small">DEVICE ID: <?= htmlspecialchars((string) $trustedId) ?></div>
                                <div class="small">Last login: <?= htmlspecialchars((string) ($trusted['last_seen'] ?? 'Unknown')) ?></div>
                                <div class="small">Approx. location: IP pattern <?= htmlspecialchars(ipPattern((string) ($trusted['last_ip'] ?? ''))) ?></div>
                                <div class="small">Signals: <?= htmlspecialchars((string) ($trustedSignals['device_type'] ?? 'Unknown')) ?>, <?= htmlspecialchars((string) ($trustedSignals['screen'] ?? 'Unknown')) ?>, <?= htmlspecialchars((string) ($trustedSignals['timezone'] ?? 'Unknown')) ?></div>
                            </li>
                        <?php endforeach; ?>
                    </ul>
                </section>
            <?php endif; ?>

            <div class="footer-notes">
                <strong>Reliability design:</strong>
                IDs are not client-editable. A cross-browser device signature keeps the same DEVICE ID for the same account on the same device profile.
                Each device signature is locked to exactly one USER ID and one DEVICE ID.
            </div>
        </section>
    </main>

    <script>
        (function () {
            const signalsInput = document.getElementById("signals");

            function inferDeviceType() {
                const ua = navigator.userAgent || "";
                if (/ipad|tablet/i.test(ua)) {
                    return "Tablet";
                }
                if (/mobi|android|iphone/i.test(ua)) {
                    return "Mobile";
                }
                return "Desktop";
            }

            function inferBrowser() {
                const ua = navigator.userAgent || "";
                if (/Edg\//.test(ua)) return "Edge";
                if (/OPR\//.test(ua)) return "Opera";
                if (/Chrome\//.test(ua)) return "Chrome";
                if (/Firefox\//.test(ua)) return "Firefox";
                if (/Safari\//.test(ua) && !/Chrome\//.test(ua)) return "Safari";
                return "Unknown Browser";
            }

            function inferOs() {
                const ua = navigator.userAgent || "";
                if (/Windows/i.test(ua)) return "Windows";
                if (/Mac OS X/i.test(ua)) return "macOS";
                if (/Android/i.test(ua)) return "Android";
                if (/iPhone|iPad/i.test(ua)) return "iOS";
                if (/Linux/i.test(ua)) return "Linux";
                return "Unknown OS";
            }

            function updateSignals() {
                const signals = {
                    browser: inferBrowser(),
                    os: inferOs(),
                    device_type: inferDeviceType(),
                    screen: (window.screen ? window.screen.width + "x" + window.screen.height : "Unknown"),
                    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "Unknown",
                    language: navigator.language || "Unknown"
                };

                signalsInput.value = JSON.stringify(signals);
            }

            updateSignals();

            document.querySelectorAll("button[data-confirm]").forEach(function (button) {
                button.addEventListener("click", function (event) {
                    const msg = button.getAttribute("data-confirm") || "Are you sure?";
                    if (!window.confirm(msg)) {
                        event.preventDefault();
                    }
                });
            });
        })();
    </script>
</body>
</html>
