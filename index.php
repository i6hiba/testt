<?php
declare(strict_types=1);

const DEVICE_STORE_FILE = __DIR__ . '/.device_recognition_store.json';
const ATTENDANCE_STORE_FILE = __DIR__ . '/.attendance_store.json';
const APPLICATION_STORE_FILE = __DIR__ . '/.job_applications_store.json';
const VISIT_LOG_FILE = __DIR__ . '/.visit_log.json';
const ADMIN_ATTEMPTS_FILE = __DIR__ . '/.admin_login_attempts.json';
const CV_UPLOAD_DIR = __DIR__ . '/internsDocs/cv_uploads';
const MAIL_LOG_FILE = __DIR__ . '/mail.log';
const SECURITY_LOG_FILE = __DIR__ . '/security.log';
const TRUSTED_DEVICE_COOKIE = 'trusted_device_token';
const WORK_LOCATION_LAT = 15.3349052;
const WORK_LOCATION_LNG = 44.1957235;
const WORK_LOCATION_RADIUS_METERS = 500;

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

function loadApplicationStore(): array
{
    $store = loadJsonFile(APPLICATION_STORE_FILE, ['applications' => [], 'device_change_requests' => []]);
    $store['applications'] = isset($store['applications']) && is_array($store['applications']) ? $store['applications'] : [];
    $store['device_change_requests'] = isset($store['device_change_requests']) && is_array($store['device_change_requests']) ? $store['device_change_requests'] : [];
    return $store;
}

function saveApplicationStore(array $store): void
{
    saveJsonFile(APPLICATION_STORE_FILE, $store);
}

function cleanTextInput(string $value, int $maxLength): string
{
    $value = trim($value);
    $value = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $value) ?? '';
    if (strlen($value) > $maxLength) {
        $value = substr($value, 0, $maxLength);
    }
    return $value;
}

function findApplicationIndex(array $applications, string $applicationId): ?int
{
    foreach ($applications as $index => $application) {
        if (is_array($application) && (string) ($application['application_id'] ?? '') === $applicationId) {
            return (int) $index;
        }
    }

    return null;
}

function findDeviceRequestIndex(array $requests, string $requestId): ?int
{
    foreach ($requests as $index => $request) {
        if (is_array($request) && (string) ($request['request_id'] ?? '') === $requestId) {
            return (int) $index;
        }
    }

    return null;
}

function findApplicationByEmail(array $applications, string $email): ?array
{
    $email = normalizeEmail($email);
    $matches = [];
    foreach ($applications as $application) {
        if (is_array($application) && normalizeEmail((string) ($application['email'] ?? '')) === $email) {
            $matches[] = $application;
        }
    }

    usort($matches, static function (array $a, array $b): int {
        return strcmp((string) ($b['submitted_at'] ?? ''), (string) ($a['submitted_at'] ?? ''));
    });

    return $matches[0] ?? null;
}

function applicationStatusLabel(string $status): string
{
    return match ($status) {
        'accepted' => 'Accepted',
        'refused' => 'Rejected',
        default => 'Pending',
    };
}

function distanceMeters(float $aLat, float $aLng, float $bLat, float $bLng): float
{
    $radius = 6371000;
    $dLat = deg2rad($bLat - $aLat);
    $dLng = deg2rad($bLng - $aLng);
    $x = sin($dLat / 2) ** 2
        + cos(deg2rad($aLat)) * cos(deg2rad($bLat)) * sin($dLng / 2) ** 2;

    return $radius * 2 * atan2(sqrt($x), sqrt(1 - $x));
}

function parseAttendanceLocation(array $post): array
{
    $latRaw = trim((string) ($post['location_lat'] ?? ''));
    $lngRaw = trim((string) ($post['location_lng'] ?? ''));
    $accuracyRaw = trim((string) ($post['location_accuracy'] ?? ''));

    if ($latRaw === '' || $lngRaw === '' || !is_numeric($latRaw) || !is_numeric($lngRaw)) {
        return ['ok' => false, 'error' => 'Location is required before attendance. Allow location access and try again.'];
    }

    $lat = (float) $latRaw;
    $lng = (float) $lngRaw;
    if ($lat < -90 || $lat > 90 || $lng < -180 || $lng > 180) {
        return ['ok' => false, 'error' => 'Invalid location coordinates.'];
    }

    $accuracy = is_numeric($accuracyRaw) ? max(0.0, (float) $accuracyRaw) : null;
    $distance = distanceMeters($lat, $lng, WORK_LOCATION_LAT, WORK_LOCATION_LNG);
    $inside = $distance <= WORK_LOCATION_RADIUS_METERS;

    return [
        'ok' => $inside,
        'error' => $inside ? '' : 'You are out of the allowed work location range.',
        'location' => [
            'lat' => round($lat, 7),
            'lng' => round($lng, 7),
            'accuracy_meters' => $accuracy !== null ? round($accuracy, 1) : null,
            'distance_meters' => round($distance, 1),
            'allowed_radius_meters' => WORK_LOCATION_RADIUS_METERS,
            'inside_location' => $inside,
            'captured_at_utc' => gmdate('c'),
            'map_url' => mapUrl($lat, $lng),
        ],
    ];
}

function mapUrl(float $lat, float $lng): string
{
    return 'https://www.google.com/maps?q=' . rawurlencode($lat . ',' . $lng);
}

function logVisit(): void
{
    $store = loadJsonFile(VISIT_LOG_FILE, ['visits' => []]);
    $store['visits'] = isset($store['visits']) && is_array($store['visits']) ? $store['visits'] : [];
    $store['visits'][] = [
        'timestamp_utc' => gmdate('c'),
        'ip' => getClientIp(),
        'user_agent' => (string) ($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown'),
    ];
    $store['visits'] = array_slice($store['visits'], -250);
    saveJsonFile(VISIT_LOG_FILE, $store);
}

function saveUploadedCv(array $file, string $applicationId): array
{
    if (!isset($file['error']) || (int) $file['error'] !== UPLOAD_ERR_OK) {
        return ['ok' => false, 'error' => 'Upload a valid CV file.'];
    }

    $size = (int) ($file['size'] ?? 0);
    if ($size <= 0 || $size > 3 * 1024 * 1024) {
        return ['ok' => false, 'error' => 'CV file must be 3 MB or less.'];
    }

    $originalName = (string) ($file['name'] ?? 'cv');
    $extension = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));
    $allowed = ['pdf', 'doc', 'docx'];
    if (!in_array($extension, $allowed, true)) {
        return ['ok' => false, 'error' => 'CV file type must be PDF, DOC, or DOCX.'];
    }

    $tmpName = (string) ($file['tmp_name'] ?? '');
    $handle = @fopen($tmpName, 'rb');
    if ($handle === false) {
        return ['ok' => false, 'error' => 'Could not inspect the uploaded CV.'];
    }
    $signature = (string) fread($handle, 8);
    fclose($handle);

    $isPdf = str_starts_with($signature, '%PDF');
    $isZipBasedDocx = str_starts_with($signature, "PK\x03\x04") || str_starts_with($signature, "PK\x05\x06") || str_starts_with($signature, "PK\x07\x08");
    $isLegacyDoc = str_starts_with($signature, "\xD0\xCF\x11\xE0");
    if (
        ($extension === 'pdf' && !$isPdf) ||
        ($extension === 'docx' && !$isZipBasedDocx) ||
        ($extension === 'doc' && !$isLegacyDoc)
    ) {
        return ['ok' => false, 'error' => 'CV file content does not match its extension.'];
    }

    if (!is_dir(CV_UPLOAD_DIR) && !mkdir(CV_UPLOAD_DIR, 0755, true) && !is_dir(CV_UPLOAD_DIR)) {
        return ['ok' => false, 'error' => 'CV upload folder is not available.'];
    }

    $safeName = $applicationId . '.' . $extension;
    $target = CV_UPLOAD_DIR . DIRECTORY_SEPARATOR . $safeName;
    if (!move_uploaded_file($tmpName, $target)) {
        return ['ok' => false, 'error' => 'Could not save the uploaded CV.'];
    }

    return [
        'ok' => true,
        'name' => $safeName,
        'original_name' => cleanTextInput($originalName, 180),
        'path' => 'internsDocs/cv_uploads/' . $safeName,
        'size' => $size,
    ];
}

function countryDialingRules(): array
{
    return [
        'YE' => ['name' => 'Yemen', 'dial' => '+967', 'min' => 9, 'max' => 9],
        'SA' => ['name' => 'Saudi Arabia', 'dial' => '+966', 'min' => 9, 'max' => 9],
        'AE' => ['name' => 'United Arab Emirates', 'dial' => '+971', 'min' => 9, 'max' => 9],
        'EG' => ['name' => 'Egypt', 'dial' => '+20', 'min' => 10, 'max' => 10],
        'JO' => ['name' => 'Jordan', 'dial' => '+962', 'min' => 9, 'max' => 9],
        'TR' => ['name' => 'Turkey', 'dial' => '+90', 'min' => 10, 'max' => 10],
        'US' => ['name' => 'United States', 'dial' => '+1', 'min' => 10, 'max' => 10],
        'GB' => ['name' => 'United Kingdom', 'dial' => '+44', 'min' => 10, 'max' => 10],
        'IN' => ['name' => 'India', 'dial' => '+91', 'min' => 10, 'max' => 10],
    ];
}

function normalizePhoneForCountry(string $country, string $phone): array
{
    $rules = countryDialingRules();
    if (!isset($rules[$country])) {
        return ['ok' => false, 'error' => 'Choose a valid country code.'];
    }

    $digits = preg_replace('/\D+/', '', $phone) ?? '';
    $dialDigits = preg_replace('/\D+/', '', (string) $rules[$country]['dial']) ?? '';
    if ($dialDigits !== '' && str_starts_with($digits, $dialDigits)) {
        $digits = substr($digits, strlen($dialDigits));
    }
    $digits = ltrim($digits, '0');
    $length = strlen($digits);
    $min = (int) $rules[$country]['min'];
    $max = (int) $rules[$country]['max'];

    if ($length < $min || $length > $max) {
        return [
            'ok' => false,
            'error' => 'Phone number does not match the selected country. Use ' . $rules[$country]['dial'] . ' with ' . $min . ($min === $max ? '' : '-' . $max) . ' local digits.',
        ];
    }

    return [
        'ok' => true,
        'country' => $country,
        'country_name' => (string) $rules[$country]['name'],
        'dial_code' => (string) $rules[$country]['dial'],
        'local_number' => $digits,
        'full_number' => (string) $rules[$country]['dial'] . $digits,
    ];
}

function validateCvSummary(string $summary): array
{
    $trimmed = trim($summary);
    if ($trimmed === '') {
        return ['ok' => false, 'error' => 'CV / experience summary is required.'];
    }
    if (strlen($trimmed) < 80) {
        return ['ok' => false, 'error' => 'Write a real CV summary with at least 80 characters.'];
    }

    $blockedPatterns = [
        '/<\s*script\b/i',
        '/<\s*\/?\s*[a-z][^>]*>/i',
        '/\b(onerror|onload|onclick|javascript:|data:text\/html)\b/i',
        '/\b(select|insert|update|delete|drop|alter|union)\b\s+.+\b(from|into|table|where|database|values)\b/i',
        '/(--|\/\*|\*\/|;--)/',
    ];
    foreach ($blockedPatterns as $pattern) {
        if (preg_match($pattern, $trimmed)) {
            return ['ok' => false, 'error' => 'CV summary cannot contain code, HTML, scripts, or database commands.'];
        }
    }

    preg_match_all('/[\p{L}]{2,}/u', $trimmed, $wordMatches);
    $wordCount = count($wordMatches[0] ?? []);
    preg_match_all('/[A-Za-z\p{Arabic}]/u', $trimmed, $letterMatches);
    $letterCount = count($letterMatches[0] ?? []);

    if ($wordCount < 12 || $letterCount < 45) {
        return ['ok' => false, 'error' => 'CV summary must look like real written experience, not random characters.'];
    }
    if (preg_match('/(.)\1{9,}/u', $trimmed)) {
        return ['ok' => false, 'error' => 'CV summary contains repeated characters and does not look valid.'];
    }

    return ['ok' => true, 'value' => $trimmed];
}

function validatePlainTextNote(string $text, int $maxLength = 1200): array
{
    $trimmed = cleanTextInput($text, $maxLength);
    if ($trimmed === '') {
        return ['ok' => true, 'value' => ''];
    }

    $blockedPatterns = [
        '/<\s*script\b/i',
        '/<\s*\/?\s*[a-z][^>]*>/i',
        '/\b(onerror|onload|onclick|javascript:|data:text\/html)\b/i',
        '/\b(select|insert|update|delete|drop|alter|union)\b\s+.+\b(from|into|table|where|database|values)\b/i',
        '/(--|\/\*|\*\/|;--)/',
    ];
    foreach ($blockedPatterns as $pattern) {
        if (preg_match($pattern, $trimmed)) {
            return ['ok' => false, 'error' => 'Notes cannot contain code, HTML, scripts, or database commands.'];
        }
    }

    return ['ok' => true, 'value' => $trimmed];
}

function adminAttemptKey(): string
{
    return hash('sha256', getClientIp());
}

function loadAdminAttempts(): array
{
    $store = loadJsonFile(ADMIN_ATTEMPTS_FILE, ['attempts' => []]);
    $store['attempts'] = isset($store['attempts']) && is_array($store['attempts']) ? $store['attempts'] : [];
    return $store;
}

function saveAdminAttempts(array $store): void
{
    saveJsonFile(ADMIN_ATTEMPTS_FILE, $store);
}

function getAdminLockRemainingSeconds(): int
{
    $store = loadAdminAttempts();
    $row = $store['attempts'][adminAttemptKey()] ?? null;
    if (!is_array($row)) {
        return 0;
    }

    $lockedUntil = (int) ($row['locked_until'] ?? 0);
    return max(0, $lockedUntil - time());
}

function recordAdminLoginFailure(string $username): void
{
    $store = loadAdminAttempts();
    $key = adminAttemptKey();
    $now = time();
    $row = isset($store['attempts'][$key]) && is_array($store['attempts'][$key])
        ? $store['attempts'][$key]
        : ['count' => 0, 'first_at' => $now, 'locked_until' => 0];

    if ($now - (int) ($row['first_at'] ?? $now) > 900) {
        $row = ['count' => 0, 'first_at' => $now, 'locked_until' => 0];
    }

    $row['count'] = (int) ($row['count'] ?? 0) + 1;
    $row['last_at'] = $now;
    if ((int) $row['count'] >= 5) {
        $row['locked_until'] = $now + 900;
    }

    $store['attempts'][$key] = $row;
    saveAdminAttempts($store);
    logSecurityEvent('admin_login_failed', ['username' => $username, 'attempt_count' => (int) $row['count']]);
}

function clearAdminLoginFailures(): void
{
    $store = loadAdminAttempts();
    unset($store['attempts'][adminAttemptKey()]);
    saveAdminAttempts($store);
}

function restaurantPositions(): array
{
    return [
        'accountant' => [
            'title' => 'Accountant',
            'requires_cv' => true,
            'requirements' => [
                'Experience with invoices, daily sales, and expense tracking.',
                'Good Excel or spreadsheet skills.',
                'Accuracy with cash, receipts, and financial reports.',
            ],
        ],
        'chef' => [
            'title' => 'Chef',
            'requires_cv' => true,
            'requirements' => [
                'Experience preparing restaurant meals under time pressure.',
                'Knowledge of food safety and kitchen hygiene.',
                'Ability to manage ingredients, portions, and kitchen workflow.',
            ],
        ],
        'supervisor' => [
            'title' => 'Restaurant Supervisor',
            'requires_cv' => true,
            'requirements' => [
                'Experience leading staff during shifts.',
                'Strong customer service and problem-solving skills.',
                'Ability to monitor attendance, quality, and daily operations.',
            ],
        ],
        'cleaner' => [
            'title' => 'Cleaner',
            'requires_cv' => false,
            'requirements' => [
                'Commitment to cleanliness and hygiene standards.',
                'Ability to clean dining areas, kitchen zones, and restrooms.',
                'Reliability and attention to detail during shifts.',
            ],
        ],
        'waiter' => [
            'title' => 'Waiter / Waitress',
            'requires_cv' => false,
            'requirements' => [
                'Good communication with customers.',
                'Ability to take orders accurately and serve tables quickly.',
                'Professional appearance and calm behavior during busy hours.',
            ],
        ],
        'cashier' => [
            'title' => 'Cashier',
            'requires_cv' => false,
            'requirements' => [
                'Experience handling payments and receipts.',
                'Accuracy with cash and POS systems.',
                'Polite communication with customers.',
            ],
        ],
        'delivery' => [
            'title' => 'Delivery Driver',
            'requires_cv' => false,
            'requirements' => [
                'Valid driving license or motorcycle permit if required.',
                'Good knowledge of local areas and routes.',
                'Careful handling of orders and customer payments.',
            ],
        ],
    ];
}

function positionTitle(string $positionKey): string
{
    $positions = restaurantPositions();
    return (string) ($positions[$positionKey]['title'] ?? $positionKey);
}

function applicationDeviceMatches(array $application, array $signals): bool
{
    $storedSignals = (array) ($application['device_signals'] ?? []);
    if (empty($storedSignals)) {
        return false;
    }

    $currentInstallation = (string) ($signals['installation_id'] ?? '');
    $storedInstallation = (string) ($storedSignals['installation_id'] ?? '');
    if ($currentInstallation !== '' && $storedInstallation !== '' && $currentInstallation === $storedInstallation) {
        return true;
    }

    if ($currentInstallation !== '' && $storedInstallation !== '') {
        return false;
    }

    return buildDeviceFingerprint($signals) === buildDeviceFingerprint($storedSignals)
        && buildDeviceSignature($signals) === buildDeviceSignature($storedSignals);
}

function isAdminLoggedIn(): bool
{
    return !empty($_SESSION['admin_logged_in']);
}

function adminPasswordIsValid(string $password): bool
{
    $configuredHash = (string) getenv('DEVICE_ADMIN_PASSWORD_HASH');
    if ($configuredHash !== '') {
        return password_verify($password, $configuredHash);
    }

    return hash_equals('admin123', $password);
}

function appBaseUrl(): string
{
    $https = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    $scheme = $https ? 'https' : 'http';
    $host = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
    $path = strtok((string) ($_SERVER['REQUEST_URI'] ?? '/index.php'), '?');
    return $scheme . '://' . $host . $path;
}

function employeeBaseUrl(): string
{
    $https = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    $scheme = $https ? 'https' : 'http';
    $host = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
    $directory = rtrim(str_replace('\\', '/', dirname((string) ($_SERVER['SCRIPT_NAME'] ?? '/'))), '/');
    return $scheme . '://' . $host . ($directory === '' ? '' : $directory) . '/employee.php';
}

function adminDashboardUrl(): string
{
    $https = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    $scheme = $https ? 'https' : 'http';
    $host = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
    $directory = rtrim(str_replace('\\', '/', dirname((string) ($_SERVER['SCRIPT_NAME'] ?? '/'))), '/');
    return $scheme . '://' . $host . ($directory === '' ? '' : $directory) . '/admin.php';
}

function employeeStatusUrl(string $statusToken): string
{
    return employeeBaseUrl() . '?view=application_result&status_token=' . rawurlencode($statusToken);
}

function appEnv(string $key, string $default = ''): string
{
    $value = getenv($key);
    if (is_string($value) && $value !== '') {
        return $value;
    }

    if (isset($_SERVER[$key]) && is_scalar($_SERVER[$key]) && (string) $_SERVER[$key] !== '') {
        return (string) $_SERVER[$key];
    }

    if (isset($_ENV[$key]) && is_scalar($_ENV[$key]) && (string) $_ENV[$key] !== '') {
        return (string) $_ENV[$key];
    }

    return $default;
}

function sendHtmlEmail(string $email, string $subject, string $body): array
{
    $smtpHost = appEnv('APP_SMTP_HOST');
    $smtpPort = appEnv('APP_SMTP_PORT');
    $smtpUsername = appEnv('APP_SMTP_USERNAME');
    $smtpPassword = appEnv('APP_SMTP_PASSWORD');
    $smtpFrom = appEnv('APP_SMTP_FROM');
    $smtpFromName = appEnv('APP_SMTP_FROM_NAME', 'Restaurant Hiring System');

    $smtpConfigured = $smtpHost !== ''
        && $smtpPort !== ''
        && $smtpUsername !== ''
        && $smtpPassword !== ''
        && $smtpFrom !== '';

    if ($smtpConfigured) {
        $payloadPath = tempnam(sys_get_temp_dir(), 'mail_payload_');
        if ($payloadPath !== false) {
            file_put_contents($payloadPath, json_encode([
                'to' => $email,
                'subject' => $subject,
                'body' => $body,
                'smtp' => [
                    'host' => $smtpHost,
                    'port' => $smtpPort,
                    'username' => $smtpUsername,
                    'password' => $smtpPassword,
                    'from' => $smtpFrom,
                    'from_name' => $smtpFromName,
                ],
            ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));

            $scriptPath = __DIR__ . DIRECTORY_SEPARATOR . 'send_mail.ps1';
            $command = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File '
                . escapeshellarg($scriptPath)
                . ' -PayloadPath '
                . escapeshellarg($payloadPath);
            $output = [];
            $exitCode = 1;
            @exec($command . ' 2>&1', $output, $exitCode);
            @unlink($payloadPath);

            if ($exitCode === 0) {
                return ['sent' => true, 'transport' => 'smtp_powershell', 'error' => null];
            }

            return [
                'sent' => false,
                'transport' => 'smtp_powershell',
                'error' => cleanTextInput(implode(' ', $output), 1000),
            ];
        }
    }

    $fromHeader = $smtpFrom !== '' ? $smtpFrom : 'no-reply@example.local';
    $headers = "From: " . $fromHeader . "\r\nContent-Type: text/html; charset=UTF-8";
    $sent = false;
    if (filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $sent = @mail($email, $subject, $body, $headers);
    }

    return [
        'sent' => $sent,
        'transport' => 'php_mail',
        'error' => $sent ? null : 'PHP mail() failed or SMTP is not configured. Check APP_SMTP_HOST, APP_SMTP_PORT, APP_SMTP_USERNAME, APP_SMTP_PASSWORD, and APP_SMTP_FROM.',
    ];
}

function sendAcceptanceEmail(string $email, string $name, string $acceptanceToken): bool
{
    $attendanceUrl = employeeBaseUrl() . '?view=attendance&accept=' . rawurlencode($acceptanceToken);
    $subject = 'Your job application has been accepted';
    $safeName = htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
    $safeUrl = htmlspecialchars($attendanceUrl, ENT_QUOTES, 'UTF-8');
    $body = '<!doctype html><html><body style="font-family:Segoe UI,Tahoma,sans-serif;color:#121820;line-height:1.6">'
        . '<h2>Your job application has been accepted</h2>'
        . '<p>Hello ' . $safeName . ',</p>'
        . '<p>Your application was accepted. Use the button below to open the attendance setup page directly.</p>'
        . '<p><a href="' . $safeUrl . '" style="display:inline-block;background:#087f8c;color:#ffffff;padding:12px 18px;text-decoration:none;border-radius:8px;font-weight:700">Open Attendance Page</a></p>'
        . '<p>Use this link from the employee device so the system can link it for attendance.</p>'
        . '<p style="color:#5d6875;font-size:13px">' . $safeUrl . '</p>'
        . '</body></html>';

    $delivery = sendHtmlEmail($email, $subject, $body);
    $sent = (bool) $delivery['sent'];

    $logEntry = [
        'timestamp_utc' => gmdate('c'),
        'to' => $email,
        'subject' => $subject,
        'attendance_url' => $attendanceUrl,
        'mail_sent' => $sent,
        'transport' => $delivery['transport'],
        'error' => $delivery['error'],
    ];
    file_put_contents(MAIL_LOG_FILE, json_encode($logEntry, JSON_UNESCAPED_SLASHES) . PHP_EOL, FILE_APPEND | LOCK_EX);

    return $sent;
}

function sendRefusalEmail(string $email, string $name, string $notes, string $statusToken): bool
{
    $statusUrl = employeeStatusUrl($statusToken);
    $subject = 'Your job application update';
    $safeName = htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
    $safeUrl = htmlspecialchars($statusUrl, ENT_QUOTES, 'UTF-8');
    $body = '<!doctype html><html><body style="font-family:Segoe UI,Tahoma,sans-serif;color:#121820;line-height:1.6">'
        . '<h2>Your job application result is ready</h2>'
        . '<p>Hello ' . $safeName . ',</p>'
        . '<p>Use the button below to open your application status page.</p>'
        . '<p><a href="' . $safeUrl . '" style="display:inline-block;background:#087f8c;color:#ffffff;padding:12px 18px;text-decoration:none;border-radius:8px;font-weight:700">Login to Status Page</a></p>'
        . ($notes !== '' ? '<p>Admin feedback is available on the status page.</p>' : '')
        . '<p style="color:#5d6875;font-size:13px">' . $safeUrl . '</p>'
        . '</body></html>';

    $delivery = sendHtmlEmail($email, $subject, $body);
    $sent = (bool) $delivery['sent'];

    $logEntry = [
        'timestamp_utc' => gmdate('c'),
        'to' => $email,
        'subject' => $subject,
        'status_url' => $statusUrl,
        'mail_sent' => $sent,
        'transport' => $delivery['transport'],
        'error' => $delivery['error'],
    ];
    file_put_contents(MAIL_LOG_FILE, json_encode($logEntry, JSON_UNESCAPED_SLASHES) . PHP_EOL, FILE_APPEND | LOCK_EX);

    return $sent;
}

function notifyAdminNewApplication(array $application): bool
{
    $adminEmail = appEnv('APP_ADMIN_EMAIL');
    $applicationId = (string) ($application['application_id'] ?? '');
    $adminUrl = adminDashboardUrl() . '?application=' . rawurlencode($applicationId);
    $subject = 'New job application is waiting for review';
    $name = (string) ($application['name'] ?? 'Applicant');
    $email = (string) ($application['email'] ?? '');
    $position = (string) ($application['position_title'] ?? positionTitle((string) ($application['position'] ?? '')));
    $safeName = htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
    $safeEmail = htmlspecialchars($email, ENT_QUOTES, 'UTF-8');
    $safePosition = htmlspecialchars($position, ENT_QUOTES, 'UTF-8');
    $safeUrl = htmlspecialchars($adminUrl, ENT_QUOTES, 'UTF-8');
    $body = '<!doctype html><html><body style="font-family:Segoe UI,Tahoma,sans-serif;color:#121820;line-height:1.6">'
        . '<h2>New job application</h2>'
        . '<p><strong>Applicant:</strong> ' . $safeName . '<br><strong>Email:</strong> ' . $safeEmail . '<br><strong>Position:</strong> ' . $safePosition . '</p>'
        . '<p><a href="' . $safeUrl . '" style="display:inline-block;background:#087f8c;color:#ffffff;padding:12px 18px;text-decoration:none;border-radius:8px;font-weight:700">Open Admin Dashboard</a></p>'
        . '<p style="color:#5d6875;font-size:13px">' . $safeUrl . '</p>'
        . '</body></html>';

    $delivery = ['sent' => false, 'transport' => 'admin_email_not_configured', 'error' => 'APP_ADMIN_EMAIL is not configured.'];
    if (filter_var($adminEmail, FILTER_VALIDATE_EMAIL)) {
        $delivery = sendHtmlEmail($adminEmail, $subject, $body);
    }

    $sent = (bool) $delivery['sent'];
    $logEntry = [
        'timestamp_utc' => gmdate('c'),
        'type' => 'admin_new_application',
        'to' => $adminEmail !== '' ? $adminEmail : 'APP_ADMIN_EMAIL not configured',
        'subject' => $subject,
        'application_id' => $applicationId,
        'admin_url' => $adminUrl,
        'mail_sent' => $sent,
        'transport' => $delivery['transport'],
        'error' => $delivery['error'],
    ];
    file_put_contents(MAIL_LOG_FILE, json_encode($logEntry, JSON_UNESCAPED_SLASHES) . PHP_EOL, FILE_APPEND | LOCK_EX);

    return $sent;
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

function markCheckIn(string $emailHash, string $userId, string $deviceId, array $location): array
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
        'check_in_location' => $location,
    ];

    $store['records'][] = $record;
    saveAttendanceStore($store);

    return ['status' => 'checked_in', 'record' => $record];
}

function markCheckOut(string $emailHash, string $userId, string $deviceId, array $location): array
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
            $record['check_out_location'] = $location;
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

header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-src https://www.google.com; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'");
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');

$csrfToken = (string) $_SESSION['csrf_token'];
$store = loadDeviceStore();
$applicationStore = loadApplicationStore();
$storeChanged = false;
$applicationStoreChanged = false;

foreach ($applicationStore['applications'] as $index => $application) {
    if (is_array($application) && empty($application['status_token'])) {
        $applicationStore['applications'][$index]['status_token'] = createTrustedToken();
        $applicationStoreChanged = true;
    }
}

$view = (string) ($_GET['view'] ?? 'home');
$allowedViews = ['home', 'auth', 'apply', 'confirmation', 'application_result', 'attendance', 'admin', 'device_change', 'device_link', 'feedback'];
if (!in_array($view, $allowedViews, true)) {
    $view = 'home';
}
if ($view === 'admin' && !defined('ADMIN_ENTRY')) {
    $view = 'home';
}

if (empty($_SESSION['visit_logged'])) {
    logVisit();
    $_SESSION['visit_logged'] = true;
}

$errorMessage = '';
$successMessage = '';
$adminMessage = '';
$applicationMessage = '';
$results = null;
$attendanceHistory = [];
$todayAttendance = null;
$trustedDevices = [];
$resolvedUserId = 'Not assigned yet';
$resolvedDeviceId = 'Not assigned yet';
$emailInput = '';
$acceptedApplication = null;
$statusApplication = null;
$selectedApplication = null;
$deviceLinkRequest = null;
$showAttendancePage = false;
$autoRecognize = false;
$deviceWarnings = [];
$adminFilter = cleanTextInput((string) ($_GET['filter'] ?? 'all'), 20);
$adminSearch = cleanTextInput((string) ($_GET['q'] ?? ''), 120);
$selectedApplicationId = cleanTextInput((string) ($_GET['application'] ?? ''), 80);
$deviceRequestToken = cleanTextInput((string) ($_GET['device_token'] ?? ''), 120);
$statusToken = cleanTextInput((string) ($_GET['status_token'] ?? ''), 120);

$acceptanceToken = cleanTextInput((string) ($_GET['accept'] ?? ''), 120);
if ($acceptanceToken !== '') {
    foreach ($applicationStore['applications'] as $application) {
        if (
            is_array($application) &&
            (string) ($application['acceptance_token'] ?? '') === $acceptanceToken &&
            (string) ($application['status'] ?? '') === 'accepted'
        ) {
            $acceptedApplication = $application;
            $emailInput = (string) ($application['email'] ?? '');
            $view = 'attendance';
            $successMessage = 'Your application was accepted. Link this device to start using attendance.';
            break;
        }
    }
}

if ($deviceRequestToken !== '') {
    foreach ($applicationStore['device_change_requests'] as $request) {
        if (
            is_array($request) &&
            (string) ($request['change_token'] ?? '') === $deviceRequestToken &&
            (string) ($request['status'] ?? '') === 'accepted'
        ) {
            $deviceLinkRequest = $request;
            $emailInput = (string) ($request['email'] ?? '');
            $view = 'device_link';
            $successMessage = 'Your device change request was accepted. Link the new device using the same email.';
            break;
        }
    }
}

if ($selectedApplicationId !== '') {
    $selectedIndex = findApplicationIndex($applicationStore['applications'], $selectedApplicationId);
    if ($selectedIndex !== null) {
        $selectedApplication = (array) $applicationStore['applications'][$selectedIndex];
    }
}

if ($statusToken !== '') {
    foreach ($applicationStore['applications'] as $application) {
        if (is_array($application) && hash_equals((string) ($application['status_token'] ?? ''), $statusToken)) {
            $statusApplication = $application;
            $view = 'application_result';
            break;
        }
    }
    if (!is_array($statusApplication)) {
        $errorMessage = 'Application status link is invalid or expired.';
        $view = 'application_result';
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? '');
    $csrfInput = (string) ($_POST['csrf_token'] ?? '');

    if (!hash_equals($csrfToken, $csrfInput)) {
        $errorMessage = 'Invalid CSRF token.';
        logSecurityEvent('invalid_csrf_token');
    } elseif ($action === 'submit_application') {
        $view = 'apply';
        $name = cleanTextInput((string) ($_POST['name'] ?? ''), 100);
        $email = normalizeEmail((string) ($_POST['email'] ?? ''));
        $position = cleanTextInput((string) ($_POST['position'] ?? ''), 100);
        $country = cleanTextInput((string) ($_POST['country'] ?? ''), 2);
        $phoneRaw = cleanTextInput((string) ($_POST['phone'] ?? ''), 40);
        $cvText = cleanTextInput((string) ($_POST['cv_text'] ?? ''), 3000);
        $signals = parseSignals((string) ($_POST['signals'] ?? '{}'));
        $newApplicationId = createUniqueId('app');
        $phone = null;
        $positionConfig = null;
        $cvUpload = null;

        if ($name === '') {
            $errorMessage = 'Full name is required.';
        } elseif ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errorMessage = 'A valid email is required.';
        } elseif ($position === '' || !isset(restaurantPositions()[$position])) {
            $errorMessage = 'Choose a valid restaurant position.';
        } else {
            $positionConfig = restaurantPositions()[$position];
            $phoneValidation = normalizePhoneForCountry($country, $phoneRaw);
            if (!$phoneValidation['ok']) {
                $errorMessage = (string) $phoneValidation['error'];
            } else {
                $phone = $phoneValidation;
            }
        }

        if ($errorMessage === '') {
            $requiresCv = (bool) ($positionConfig['requires_cv'] ?? false);
            $summaryValidation = $requiresCv ? validateCvSummary($cvText) : validatePlainTextNote($cvText);
            if (!$summaryValidation['ok']) {
                $errorMessage = (string) $summaryValidation['error'];
            } else {
                $cvText = (string) $summaryValidation['value'];
            }
        }

        if ($errorMessage !== '') {
            // Keep the first validation message.
        } elseif ($signals === null || ($signals['installation_id'] ?? '') === '' || ($signals['installation_id'] ?? '') === 'Unknown') {
            $errorMessage = 'Device confirmation failed. Submit the application from the device you want to use.';
        } elseif ((bool) ($positionConfig['requires_cv'] ?? false)) {
            $cvUpload = saveUploadedCv((array) ($_FILES['cv_file'] ?? []), $newApplicationId);
            if (!$cvUpload['ok']) {
                $errorMessage = (string) $cvUpload['error'];
            }
        }

        if ($errorMessage === '') {
            $duplicatePending = false;
            $duplicateApplication = null;
            $deviceApplication = null;
            foreach ($applicationStore['applications'] as $application) {
                if (!is_array($application)) {
                    continue;
                }

                if (normalizeEmail((string) ($application['email'] ?? '')) === $email) {
                    $duplicatePending = true;
                    $duplicateApplication = $application;
                    break;
                }

                if (applicationDeviceMatches($application, $signals)) {
                    $deviceApplication = $application;
                    break;
                }
            }

            if ($duplicatePending) {
                $_SESSION['last_application_email'] = $email;
                $statusApplication = is_array($duplicateApplication) ? $duplicateApplication : findApplicationByEmail($applicationStore['applications'], $email);
                $applicationMessage = 'You already have an active application. Showing its current status.';
            } elseif (is_array($deviceApplication)) {
                $errorMessage = 'This device has already submitted an application. A second application from the same device is not allowed.';
            } else {
                $statusTokenForApplication = createTrustedToken();
                $newApplication = [
                    'application_id' => $newApplicationId,
                    'name' => $name,
                    'email' => $email,
                    'phone' => $phone,
                    'position' => $position,
                    'position_title' => positionTitle($position),
                    'position_requirements' => restaurantPositions()[$position]['requirements'],
                    'requires_cv' => (bool) ($positionConfig['requires_cv'] ?? false),
                    'cv_text' => $cvText,
                    'cv_file' => $cvUpload,
                    'status' => 'pending',
                    'submitted_at' => gmdate('c'),
                    'reviewed_at' => null,
                    'reviewed_by' => null,
                    'admin_notes' => null,
                    'status_token' => $statusTokenForApplication,
                    'acceptance_token' => null,
                    'status_url' => employeeStatusUrl($statusTokenForApplication),
                    'device_signals' => $signals,
                    'ip' => getClientIp(),
                ];
                $adminNotificationSent = notifyAdminNewApplication($newApplication);
                $newApplication['admin_notification_status'] = $adminNotificationSent ? 'mail_sent' : 'logged_only';
                $applicationStore['applications'][] = $newApplication;
                $applicationStoreChanged = true;
                $applicationMessage = 'Your application was sent to the admin for review.';
                $_SESSION['last_application_email'] = $email;
                $statusApplication = $newApplication;
                $view = 'confirmation';
            }
        }
    } elseif ($action === 'admin_login') {
        $view = 'admin';
        $username = cleanTextInput((string) ($_POST['username'] ?? ''), 80);
        $password = (string) ($_POST['password'] ?? '');
        $lockRemaining = getAdminLockRemainingSeconds();

        if ($lockRemaining > 0) {
            $errorMessage = 'Too many failed login attempts. Try again in ' . (int) ceil($lockRemaining / 60) . ' minutes.';
            logSecurityEvent('admin_login_locked', ['username' => $username]);
        } elseif ($username === 'admin' && adminPasswordIsValid($password)) {
            $_SESSION['admin_logged_in'] = true;
            clearAdminLoginFailures();
            session_regenerate_id(true);
            $adminMessage = 'Admin login successful.';
        } else {
            $errorMessage = 'Invalid admin username or password.';
            recordAdminLoginFailure($username);
        }
    } elseif ($action === 'admin_logout') {
        $view = 'admin';
        unset($_SESSION['admin_logged_in']);
        session_regenerate_id(true);
        $adminMessage = 'Admin logged out.';
    } elseif ($action === 'review_application') {
        $view = 'admin';
        if (!isAdminLoggedIn()) {
            $errorMessage = 'Admin login is required.';
        } else {
            $applicationId = cleanTextInput((string) ($_POST['application_id'] ?? ''), 80);
            $decision = cleanTextInput((string) ($_POST['decision'] ?? ''), 20);
            $adminNotesResult = validatePlainTextNote((string) ($_POST['admin_notes'] ?? ''), 1200);
            $adminNotes = (string) ($adminNotesResult['value'] ?? '');
            $index = findApplicationIndex($applicationStore['applications'], $applicationId);

            if (!$adminNotesResult['ok']) {
                $errorMessage = (string) $adminNotesResult['error'];
            } elseif ($index === null) {
                $errorMessage = 'Application was not found.';
            } elseif (!in_array($decision, ['accepted', 'refused'], true)) {
                $errorMessage = 'Invalid review decision.';
            } else {
                $application = (array) $applicationStore['applications'][$index];
                if ((string) ($application['status'] ?? '') !== 'pending') {
                    $errorMessage = 'This application was already reviewed.';
                } else {
                    $application['status'] = $decision;
                    $application['reviewed_at'] = gmdate('c');
                    $application['reviewed_by'] = 'admin';
                    $application['admin_notes'] = $adminNotes;
                    if (empty($application['status_token'])) {
                        $application['status_token'] = createTrustedToken();
                    }
                    $application['status_url'] = employeeStatusUrl((string) $application['status_token']);

                    if ($decision === 'accepted') {
                        $application['acceptance_token'] = createTrustedToken();
                        $mailSent = sendAcceptanceEmail(
                            (string) ($application['email'] ?? ''),
                            (string) ($application['name'] ?? 'Applicant'),
                            (string) $application['acceptance_token']
                        );
                        $application['notification_status'] = $mailSent ? 'mail_sent' : 'logged_only';
                        $adminMessage = $mailSent
                            ? 'Application accepted. Acceptance email was sent.'
                            : 'Application accepted. Email was logged because mail delivery is not configured.';
                    } else {
                        $mailSent = sendRefusalEmail(
                            (string) ($application['email'] ?? ''),
                            (string) ($application['name'] ?? 'Applicant'),
                            $adminNotes,
                            (string) $application['status_token']
                        );
                        $application['notification_status'] = $mailSent ? 'mail_sent' : 'logged_only';
                        $adminMessage = $mailSent
                            ? 'Application refused. Refusal email was sent.'
                            : 'Application refused. Email was logged because mail delivery is not configured.';
                    }

                    $applicationStore['applications'][$index] = $application;
                    $applicationStoreChanged = true;
                    $selectedApplication = $application;
                }
            }
        }
    } elseif ($action === 'check_status') {
        $view = 'status';
        $email = normalizeEmail((string) ($_POST['email'] ?? ''));
        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errorMessage = 'Enter a valid email to check your application.';
        } else {
            $_SESSION['last_application_email'] = $email;
            $statusApplication = findApplicationByEmail($applicationStore['applications'], $email);
            if (!is_array($statusApplication)) {
                $errorMessage = 'No application was found for this email.';
            }
        }
    } elseif ($action === 'request_device_change') {
        $view = 'device_change';
        $email = normalizeEmail((string) ($_POST['email'] ?? ''));
        $reasonResult = validatePlainTextNote((string) ($_POST['reason'] ?? ''), 1200);
        $reason = (string) ($reasonResult['value'] ?? '');
        $application = findApplicationByEmail($applicationStore['applications'], $email);

        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errorMessage = 'Enter the accepted employee email.';
        } elseif (!$reasonResult['ok']) {
            $errorMessage = (string) $reasonResult['error'];
        } elseif (!is_array($application) || (string) ($application['status'] ?? '') !== 'accepted') {
            $errorMessage = 'Only accepted employees can request a device change.';
        } elseif ($reason === '') {
            $errorMessage = 'Write the reason for changing your device.';
        } else {
            $applicationStore['device_change_requests'][] = [
                'request_id' => createUniqueId('chg'),
                'application_id' => (string) ($application['application_id'] ?? ''),
                'name' => (string) ($application['name'] ?? ''),
                'email' => $email,
                'reason' => $reason,
                'status' => 'pending',
                'submitted_at' => gmdate('c'),
                'reviewed_at' => null,
                'reviewed_by' => null,
                'admin_feedback' => null,
                'change_token' => null,
            ];
            $applicationStoreChanged = true;
            $applicationMessage = 'Your device change request was sent. Admin will review it.';
        }
    } elseif ($action === 'review_device_change') {
        $view = 'admin';
        if (!isAdminLoggedIn()) {
            $errorMessage = 'Admin login is required.';
        } else {
            $requestId = cleanTextInput((string) ($_POST['request_id'] ?? ''), 80);
            $decision = cleanTextInput((string) ($_POST['decision'] ?? ''), 20);
            $feedbackResult = validatePlainTextNote((string) ($_POST['admin_feedback'] ?? ''), 1200);
            $feedback = (string) ($feedbackResult['value'] ?? '');
            $index = findDeviceRequestIndex($applicationStore['device_change_requests'], $requestId);

            if (!$feedbackResult['ok']) {
                $errorMessage = (string) $feedbackResult['error'];
            } elseif ($index === null) {
                $errorMessage = 'Device change request was not found.';
            } elseif (!in_array($decision, ['accepted', 'refused'], true)) {
                $errorMessage = 'Invalid device change decision.';
            } else {
                $request = (array) $applicationStore['device_change_requests'][$index];
                $request['status'] = $decision;
                $request['reviewed_at'] = gmdate('c');
                $request['reviewed_by'] = 'admin';
                $request['admin_feedback'] = $feedback;
                if ($decision === 'accepted') {
                    $request['change_token'] = createTrustedToken();
                    $adminMessage = 'Device change accepted. The new-device link is ready for the employee.';
                } else {
                    $adminMessage = 'Device change denied. Feedback was saved.';
                }
                $applicationStore['device_change_requests'][$index] = $request;
                $applicationStoreChanged = true;
            }
        }
    } elseif ($action === 'link_changed_device') {
        $view = 'device_link';
        $emailInput = trim((string) ($_POST['email'] ?? ''));
        $normalizedEmail = normalizeEmail($emailInput);
        $token = cleanTextInput((string) ($_POST['device_token'] ?? ''), 120);
        $signals = parseSignals((string) ($_POST['signals'] ?? '{}'));
        $request = null;

        foreach ($applicationStore['device_change_requests'] as $candidate) {
            if (
                is_array($candidate) &&
                (string) ($candidate['change_token'] ?? '') === $token &&
                (string) ($candidate['status'] ?? '') === 'accepted' &&
                normalizeEmail((string) ($candidate['email'] ?? '')) === $normalizedEmail
            ) {
                $request = $candidate;
                break;
            }
        }

        if (!is_array($request)) {
            $errorMessage = 'This device change link is not valid for the entered email.';
        } elseif ($signals === null || ($signals['installation_id'] ?? '') === '' || ($signals['installation_id'] ?? '') === 'Unknown') {
            $errorMessage = 'Device verification failed. Try again from the new device.';
        } elseif (!validateSignalsAgainstUserAgent($signals)) {
            $errorMessage = 'Device verification failed because browser signals do not match the request.';
        } else {
            $emailHash = hashEmail($normalizedEmail);
            $existingUser = $store['users'][$emailHash] ?? [
                'user_id' => createUniqueId('usr'),
                'devices' => [],
                'devices_by_signature' => [],
                'registered_at' => gmdate('c'),
            ];
            $userId = (string) ($existingUser['user_id'] ?? createUniqueId('usr'));

            foreach ((array) ($existingUser['devices'] ?? []) as $oldDevice) {
                if (!is_array($oldDevice)) { continue; }
                unset($store['device_owner_by_signature'][(string) ($oldDevice['signature'] ?? '')]);
                unset($store['device_owner_by_fingerprint'][(string) ($oldDevice['fingerprint'] ?? '')]);
                unset($store['device_owner_by_installation'][(string) ($oldDevice['installation_id'] ?? '')]);
            }

            $signature = buildDeviceSignature($signals);
            $deviceFingerprint = buildDeviceFingerprint($signals);
            $installationId = (string) ($signals['installation_id'] ?? '');
            $deviceId = createUniqueId('dev');
            $existingUser['devices'] = [
                $deviceId => [
                    'device_id' => $deviceId,
                    'signature' => $signature,
                    'fingerprint' => $deviceFingerprint,
                    'installation_id' => $installationId,
                    'label' => buildDeviceLabel($signals),
                    'signals' => $signals,
                    'first_seen' => gmdate('c'),
                    'last_seen' => gmdate('c'),
                    'last_ip' => getClientIp(),
                ],
            ];
            $existingUser['devices_by_signature'] = [$signature => $deviceId];
            $existingUser['user_id'] = $userId;
            $store['users'][$emailHash] = $existingUser;

            $ownerEntry = ['email_hash' => $emailHash, 'user_id' => $userId, 'device_id' => $deviceId];
            $store['device_owner_by_signature'][$signature] = $ownerEntry;
            $store['device_owner_by_fingerprint'][$deviceFingerprint] = $ownerEntry;
            $store['device_owner_by_installation'][$installationId] = $ownerEntry;
            issueTrustedAccess($store, $emailHash, $userId, $deviceId, $signature);
            $storeChanged = true;

            $resolvedUserId = $userId;
            $resolvedDeviceId = $deviceId;
            $showAttendancePage = true;
            $trustedDevices = (array) $existingUser['devices'];
            $attendanceHistory = getAttendanceHistory($resolvedUserId);
            $todayAttendance = getTodayAttendanceRecord($resolvedUserId, $resolvedDeviceId);
            $view = 'attendance';
            $successMessage = 'The new device was linked successfully. Attendance is ready.';
        }
    } elseif ($action === 'mark_attendance' || $action === 'mark_checkout') {
        $view = 'attendance';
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
            $locationResult = parseAttendanceLocation($_POST);
            if (!$locationResult['ok']) {
                $attendance = ['status' => 'location_failed', 'record' => null];
                $errorMessage = (string) $locationResult['error'];
                logSecurityEvent('attendance_location_rejected', [
                    'user_id' => $resolvedUserId,
                    'device_id' => $resolvedDeviceId,
                    'reason' => $locationResult['error'],
                    'location' => $locationResult['location'] ?? null,
                ]);
            } else {
                $attendance = $action === 'mark_attendance'
                    ? markCheckIn($emailHash, $resolvedUserId, $resolvedDeviceId, (array) $locationResult['location'])
                    : markCheckOut($emailHash, $resolvedUserId, $resolvedDeviceId, (array) $locationResult['location']);
            }
            $attendanceHistory = getAttendanceHistory($resolvedUserId);
            $todayAttendance = getTodayAttendanceRecord($resolvedUserId, $resolvedDeviceId);
            $trustedDevices = isset($store['users'][$emailHash]['devices']) && is_array($store['users'][$emailHash]['devices'])
                ? $store['users'][$emailHash]['devices']
                : [];
            $showAttendancePage = true;

            if ($attendance['status'] === 'location_failed') {
                $errorMessage = $errorMessage !== '' ? $errorMessage : 'Location verification failed.';
            } elseif ($attendance['status'] === 'checked_in') {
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
        $view = 'attendance';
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
                $acceptedLinkToken = cleanTextInput((string) ($_POST['accepted_link_token'] ?? ''), 120);
                $emailInput = trim((string) ($_POST['email'] ?? ''));
                if ($acceptedLinkToken !== '') {
                    $linkedApplication = null;
                    foreach ($applicationStore['applications'] as $candidate) {
                        if (
                            is_array($candidate) &&
                            (string) ($candidate['acceptance_token'] ?? '') === $acceptedLinkToken &&
                            (string) ($candidate['status'] ?? '') === 'accepted'
                        ) {
                            $linkedApplication = $candidate;
                            break;
                        }
                    }

                    if (is_array($linkedApplication)) {
                        $emailInput = (string) ($linkedApplication['email'] ?? '');
                    } else {
                        $errorMessage = 'This attendance link is no longer valid.';
                    }
                }
                $normalizedEmail = normalizeEmail($emailInput);

                if ($errorMessage !== '') {
                    // Keep the existing error.
                } elseif ($normalizedEmail === '') {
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

if ($_SERVER['REQUEST_METHOD'] !== 'POST' && $view === 'attendance') {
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

if ($_SERVER['REQUEST_METHOD'] !== 'POST' && defined('EMPLOYEE_ENTRY') && !$showAttendancePage && $view !== 'admin') {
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
            $view = 'attendance';
            $resolvedUserId = $userId;
            $resolvedDeviceId = $deviceId;
            $showAttendancePage = true;
            $trustedDevices = (array) ($store['users'][$emailHash]['devices'] ?? []);
            $attendanceHistory = getAttendanceHistory($userId);
            $todayAttendance = getTodayAttendanceRecord($userId, $deviceId);
        }
    }
}

if ($storeChanged) {
    saveDeviceStore($store);
}
if ($applicationStoreChanged) {
    saveApplicationStore($applicationStore);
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
            --bg: #101418;
            --bg-soft: #172026;
            --card: #ffffff;
            --text: #121820;
            --muted: #5d6875;
            --line: #d8dee6;
            --ok: #13704b;
            --ok-bg: #f0fdf4;
            --warn: #9a5a00;
            --warn-bg: #fffbeb;
            --danger: #a52323;
            --danger-bg: #fef2f2;
            --accent: #087f8c;
            --accent-2: #d97706;
            --ink: #f8fafc;
        }

        * { box-sizing: border-box; }
        body {
            margin: 0;
            min-height: 100vh;
            font-family: "Segoe UI", Tahoma, sans-serif;
            color: var(--text);
            background: linear-gradient(135deg, var(--bg) 0%, var(--bg-soft) 58%, #22313a 100%);
            padding: 20px;
        }
        .wrap { width: min(1180px, 100%); margin: 0 auto; }
        .hero, .panel {
            background: var(--card);
            border-radius: 8px;
            box-shadow: 0 24px 70px rgba(0, 0, 0, 0.22);
        }
        .hero { padding: 30px; margin-bottom: 18px; display: grid; grid-template-columns: 1.5fr 1fr; gap: 24px; align-items: end; }
        .hero h1 { margin: 0 0 10px; font-size: clamp(30px, 4vw, 54px); line-height: 1.02; letter-spacing: 0; }
        .hero p { margin: 0; color: var(--muted); line-height: 1.65; max-width: 780px; }
        .hero-stat { border: 1px solid var(--line); border-radius: 8px; padding: 16px; background: #f7fafc; }
        .hero-stat strong { display:block; font-size: 32px; }
        .panel { padding: 22px; margin-bottom: 18px; }
        .msg { border-radius: 8px; padding: 14px 16px; margin-bottom: 16px; line-height: 1.5; }
        .msg-success { background: var(--ok-bg); color: var(--ok); border-left: 4px solid var(--ok); }
        .msg-error { background: var(--danger-bg); color: var(--danger); border-left: 4px solid var(--danger); }
        .msg-info { background: #eff6ff; color: #1d4ed8; border-left: 4px solid var(--accent-2); }
        .grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
        .field { display: flex; flex-direction: column; gap: 8px; }
        .field label, .meta-label { font-weight: 700; }
        input, textarea, select {
            width: 100%; border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; font: inherit;
        }
        textarea { min-height: 140px; resize: vertical; line-height: 1.5; }
        input:focus, textarea:focus, select:focus { outline: 3px solid rgba(14, 165, 233, 0.18); border-color: var(--accent-2); }
        .readonly {
            border: 1px dashed var(--line); border-radius: 8px; padding: 12px 14px; background: #f8fafc; word-break: break-word;
        }
        .actions { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 16px; }
        .topnav { display: flex; gap: 10px; flex-wrap: wrap; margin: 0 0 18px; }
        .topnav a {
            color: #fff; text-decoration: none; border: 1px solid rgba(255,255,255,0.28); border-radius: 8px; padding: 10px 14px; font-weight: 700;
        }
        .topnav a.active { background: #fff; color: var(--text); }
        .table-wrap { overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; min-width: 760px; }
        th, td { text-align: left; border-bottom: 1px solid var(--line); padding: 12px; vertical-align: top; }
        th { color: var(--muted); font-size: 13px; text-transform: uppercase; }
        .status { font-weight: 800; text-transform: uppercase; }
        .status-pending { color: var(--warn); }
        .status-accepted { color: var(--ok); }
        .status-refused { color: var(--danger); }
        button {
            border: 0; border-radius: 8px; padding: 12px 18px; font: inherit; font-weight: 700; cursor: pointer;
        }
        .btn-primary { background: linear-gradient(135deg, var(--accent), #0b5962); color: #fff; }
        .btn-secondary { background: #e2e8f0; color: #0f172a; }
        .btn-danger { background: #fee2e2; color: var(--danger); }
        .badge {
            display: inline-block; border-radius: 999px; padding: 6px 10px; font-size: 13px; font-weight: 700;
        }
        .badge-known { background: #dcfce7; color: var(--ok); }
        .badge-new { background: #fef3c7; color: var(--warn); }
        .result-grid, .history-list { margin-top: 14px; }
        .result-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
        .history-item, .device-item {
            border: 1px solid var(--line); border-radius: 8px; background: #f8fafc; padding: 14px; margin-top: 10px;
        }
        .cards { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; }
        .choice, .metric {
            border: 1px solid var(--line); border-radius: 8px; background: #fff; padding: 18px; text-decoration: none; color: var(--text);
        }
        .choice:hover { border-color: var(--accent); box-shadow: 0 12px 32px rgba(8, 127, 140, 0.16); }
        .choice strong, .metric strong { display: block; font-size: 22px; margin-bottom: 8px; }
        .flow { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 10px; margin-top: 18px; }
        .step { background: #f8fafc; border: 1px solid var(--line); border-radius: 8px; padding: 12px; min-height: 84px; }
        .step span { display:block; color: var(--muted); font-size: 12px; font-weight: 800; text-transform: uppercase; margin-bottom: 6px; }
        .split { display:grid; grid-template-columns: 1fr 1fr; gap: 18px; align-items:start; }
        .tabs { display:flex; flex-wrap:wrap; gap:8px; margin-bottom: 16px; }
        .tabs a { color: var(--text); text-decoration:none; border:1px solid var(--line); border-radius:8px; padding:9px 12px; background:#fff; font-weight:700; }
        .tabs a.active { background: #102027; color: #fff; border-color:#102027; }
        .right { text-align:right; }
        .location-check { border: 1px solid var(--line); border-radius: 8px; padding: 14px; margin-top: 14px; background: #f8fafc; }
        .location-check[data-state="inside"] { border-color: #86efac; background: #f0fdf4; }
        .location-check[data-state="outside"] { border-color: #fca5a5; background: #fef2f2; }
        .location-map { display: none; width: 100%; height: 260px; margin-top: 12px; border: 1px solid var(--line); border-radius: 10px; overflow: hidden; background: #e5e7eb; }
        .location-map iframe { width: 100%; height: 100%; border: 0; display: block; }
        .small { color: var(--muted); font-size: 14px; line-height: 1.5; }
        ul.warn-list { margin: 14px 0 0; color: var(--warn); }
        @media (max-width: 760px) {
            body { padding: 12px; }
            .hero, .grid, .result-grid, .cards, .flow, .split { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>
    <div class="wrap">
        <nav class="topnav">
            <?php if (defined('ADMIN_ENTRY')): ?>
                <a class="active" href="admin.php">Admin Dashboard</a>
            <?php else: ?>
                <a class="<?= $view === 'home' ? 'active' : '' ?>" href="index.php">Start</a>
                <a class="<?= $view === 'apply' ? 'active' : '' ?>" href="employee.php?view=apply">Employee Form</a>
            <?php endif; ?>
        </nav>

        <section class="hero">
            <div>
                <h1>Restaurant Hiring and Attendance</h1>
                <p>Apply for a restaurant position, wait for admin review by email, then use the approved device to record daily attendance after acceptance.</p>
            </div>
            <div class="hero-stat">
                <strong><?= count($applicationStore['applications']) ?></strong>
                <span class="small">Applications tracked in this test workspace</span>
            </div>
        </section>

        <?php
            $counts = ['pending' => 0, 'accepted' => 0, 'refused' => 0];
            foreach ($applicationStore['applications'] as $application) {
                if (!is_array($application)) { continue; }
                $status = (string) ($application['status'] ?? 'pending');
                if (isset($counts[$status])) { $counts[$status]++; }
            }
            if ($view !== 'application_result' && !is_array($statusApplication) && !empty($_SESSION['last_application_email'])) {
                $statusApplication = findApplicationByEmail($applicationStore['applications'], (string) $_SESSION['last_application_email']);
            }
        ?>

        <?php if ($applicationMessage !== ''): ?>
            <div class="msg msg-success"><?= htmlspecialchars($applicationMessage) ?></div>
        <?php endif; ?>

        <?php if ($view === 'home'): ?>
            <section class="panel">
                <h2 style="margin-top:0;">Choose Action</h2>
                <div class="cards">
                    <a class="choice" href="employee.php?view=apply">
                        <strong>I am an Employee</strong>
                        <span class="small">Submit your application, upload your CV, and later start attendance after acceptance.</span>
                    </a>
                </div>
                <div class="flow">
                    <div class="step"><span>01</span>Loading page logs the visit</div>
                    <div class="step"><span>02</span>Employee submits form and CV</div>
                    <div class="step"><span>03</span>Admin reviews and decides</div>
                    <div class="step"><span>04</span>Employee receives result</div>
                    <div class="step"><span>05</span>Accepted employee starts attendance</div>
                </div>
            </section>
        <?php endif; ?>

        <?php if ($view === 'apply'): ?>
            <section class="panel">
                <?php if ($errorMessage !== ''): ?><div class="msg msg-error"><?= htmlspecialchars($errorMessage) ?></div><?php endif; ?>
                <?php if (is_array($statusApplication) && $errorMessage === ''): ?>
                    <?php $currentStatus = (string) ($statusApplication['status'] ?? 'pending'); ?>
                    <h2 style="margin-top:0;">Application Submitted</h2>
                    <div class="device-item">
                        <strong><?= htmlspecialchars(applicationStatusLabel($currentStatus)) ?></strong>
                        <div class="small">Applicant: <?= htmlspecialchars((string) ($statusApplication['name'] ?? '')) ?></div>
                        <div class="small">Position: <?= htmlspecialchars((string) ($statusApplication['position_title'] ?? positionTitle((string) ($statusApplication['position'] ?? '')))) ?></div>
                        <?php if ($currentStatus === 'accepted'): ?>
                            <div class="msg msg-success" style="margin-top:12px;">Your application was accepted. Open attendance from this approved device.</div>
                            <div class="actions">
                                <a class="btn-primary" style="text-decoration:none; display:inline-block;" href="employee.php?view=attendance&accept=<?= urlencode((string) ($statusApplication['acceptance_token'] ?? '')) ?>">Open Attendance Page</a>
                            </div>
                        <?php elseif ($currentStatus === 'refused'): ?>
                            <div class="msg msg-error" style="margin-top:12px;">Sorry, your application was not accepted.</div>
                            <?php if (!empty($statusApplication['admin_notes'])): ?>
                                <div class="readonly"><?= htmlspecialchars((string) $statusApplication['admin_notes']) ?></div>
                            <?php endif; ?>
                        <?php else: ?>
                            <div class="msg msg-info" style="margin-top:12px;">Your application was sent successfully. Please wait while admin reviews it. The acceptance or refusal result will be sent to your email.</div>
                        <?php endif; ?>
                    </div>
                <?php else: ?>
                <h2 style="margin-top:0;">Employee Form</h2>
                <form method="post" enctype="multipart/form-data">
                    <input type="hidden" name="action" value="submit_application">
                    <input type="hidden" name="signals" class="signals-field">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                    <div class="grid">
                        <div class="field">
                            <label for="name">Full Name</label>
                            <input id="name" name="name" required maxlength="100" placeholder="Your full name">
                        </div>
                        <div class="field">
                            <label for="apply-email">Email</label>
                            <input type="email" id="apply-email" name="email" required maxlength="120" placeholder="name@example.com">
                        </div>
                        <div class="field">
                            <label for="phone">Phone</label>
                            <div class="grid" style="grid-template-columns: 0.9fr 1.1fr;">
                                <select id="country" name="country" required>
                                    <option value="">Country code</option>
                                    <?php foreach (countryDialingRules() as $code => $rule): ?>
                                        <option value="<?= htmlspecialchars($code) ?>"><?= htmlspecialchars((string) $rule['dial'] . ' ' . (string) $rule['name']) ?></option>
                                    <?php endforeach; ?>
                                </select>
                                <input id="phone" name="phone" required maxlength="40" placeholder="Local number only">
                            </div>
                            <span class="small">The number is validated against the selected country code.</span>
                        </div>
                        <div class="field">
                            <label for="position">Requested Position</label>
                            <select id="position" name="position" required>
                                <option value="">Choose a restaurant position</option>
                                <?php foreach (restaurantPositions() as $key => $positionOption): ?>
                                    <option value="<?= htmlspecialchars($key) ?>"><?= htmlspecialchars((string) $positionOption['title']) ?></option>
                                <?php endforeach; ?>
                            </select>
                            <div class="readonly" id="position-requirements" style="display:none;"></div>
                        </div>
                        <div class="field cv-only">
                            <label for="cv-file">Upload CV</label>
                            <input type="file" id="cv-file" name="cv_file" accept=".pdf,.doc,.docx">
                            <span class="small">Required only for accountant, chef, and supervisor roles. PDF, DOC, or DOCX up to 3 MB.</span>
                        </div>
                    </div>
                    <div class="field" style="margin-top:14px;">
                        <label for="cv-text" id="cv-text-label">Experience Summary</label>
                        <textarea id="cv-text" name="cv_text" maxlength="3000" placeholder="Briefly describe relevant experience, availability, or notes for the restaurant manager."></textarea>
                        <span class="small" id="cv-text-help">For roles that require CV, write a real experience summary. For other roles, this field is optional. HTML, scripts, SQL-like commands, and random text are rejected.</span>
                    </div>
                    <div class="actions">
                        <button class="btn-primary" type="submit">Submit Application</button>
                    </div>
                </form>
                <?php endif; ?>
            </section>
        <?php endif; ?>

        <?php if ($view === 'confirmation'): ?>
            <section class="panel">
                <h2 style="margin-top:0;">Confirmation Page</h2>
                <div class="msg msg-success">Application submitted successfully. Status is Pending, and admin will review it.</div>
                <div class="actions">
                    <?php if (is_array($statusApplication) && !empty($statusApplication['status_token'])): ?>
                        <a class="btn-primary" style="text-decoration:none; display:inline-block;" href="<?= htmlspecialchars(employeeStatusUrl((string) $statusApplication['status_token'])) ?>">Show Waiting Status</a>
                    <?php else: ?>
                        <a class="btn-primary" style="text-decoration:none; display:inline-block;" href="employee.php?view=apply">Show Waiting Status</a>
                    <?php endif; ?>
                </div>
            </section>
        <?php endif; ?>

        <?php if ($view === 'application_result'): ?>
            <section class="panel">
                <h2 style="margin-top:0;">Application Status</h2>
                <?php if ($errorMessage !== ''): ?><div class="msg msg-error"><?= htmlspecialchars($errorMessage) ?></div><?php endif; ?>
                <?php if (is_array($statusApplication)): ?>
                    <?php $status = (string) ($statusApplication['status'] ?? 'pending'); ?>
                    <div class="device-item">
                        <strong><?= htmlspecialchars(applicationStatusLabel($status)) ?></strong>
                        <div class="small">Applicant: <?= htmlspecialchars((string) ($statusApplication['name'] ?? '')) ?></div>
                        <div class="small">Position: <?= htmlspecialchars((string) ($statusApplication['position_title'] ?? positionTitle((string) ($statusApplication['position'] ?? '')))) ?></div>
                        <?php if ($status === 'accepted'): ?>
                            <div class="msg msg-success" style="margin-top:12px;">Congrats, you are hired.</div>
                            <div class="actions">
                                <a class="btn-primary" style="text-decoration:none; display:inline-block;" href="employee.php?view=attendance&accept=<?= urlencode((string) ($statusApplication['acceptance_token'] ?? '')) ?>">Starting Button</a>
                                <a class="btn-secondary" style="text-decoration:none; display:inline-block;" href="employee.php?view=device_change">Need to Change Device</a>
                            </div>
                        <?php elseif ($status === 'refused'): ?>
                            <div class="msg msg-error" style="margin-top:12px;">Sorry, you're not hired.</div>
                            <?php if (!empty($statusApplication['admin_notes'])): ?>
                                <div class="readonly"><?= htmlspecialchars((string) $statusApplication['admin_notes']) ?></div>
                            <?php endif; ?>
                        <?php else: ?>
                            <div class="msg msg-info" style="margin-top:12px;">Your application is pending. Admin will review it.</div>
                        <?php endif; ?>
                    </div>
                <?php endif; ?>
            </section>
        <?php endif; ?>

        <?php if ($view === 'device_change'): ?>
            <section class="panel">
                <h2 style="margin-top:0;">Need to Change Device</h2>
                <?php if ($errorMessage !== ''): ?><div class="msg msg-error"><?= htmlspecialchars($errorMessage) ?></div><?php endif; ?>
                <form method="post">
                    <input type="hidden" name="action" value="request_device_change">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                    <div class="grid">
                        <div class="field">
                            <label for="change-email">Accepted Employee Email</label>
                            <input type="email" id="change-email" name="email" required maxlength="120" value="<?= htmlspecialchars((string) ($_SESSION['last_application_email'] ?? '')) ?>">
                        </div>
                        <div class="field">
                            <div class="meta-label">Admin Review</div>
                            <div class="readonly">Your request will stay pending until admin accepts or denies it.</div>
                        </div>
                    </div>
                    <div class="field" style="margin-top:14px;">
                        <label for="reason">Reason</label>
                        <textarea id="reason" name="reason" required maxlength="1200" placeholder="Explain why you need to change the device."></textarea>
                    </div>
                    <div class="actions"><button class="btn-primary" type="submit">Request to Change the Device</button></div>
                </form>
            </section>
        <?php endif; ?>

        <?php if ($view === 'device_link'): ?>
            <section class="panel">
                <h2 style="margin-top:0;">Add Email to the New Device</h2>
                <div class="msg msg-info">Use the accepted employee email on this new device. After linking, attendance will open from this device.</div>
                <form method="post" id="new-device-form">
                    <input type="hidden" name="action" value="link_changed_device">
                    <input type="hidden" name="device_token" value="<?= htmlspecialchars($deviceRequestToken) ?>">
                    <input type="hidden" name="signals" class="signals-field">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                    <div class="grid">
                        <div class="field">
                            <label for="new-device-email">Email</label>
                            <input type="email" id="new-device-email" name="email" required maxlength="120" value="<?= htmlspecialchars($emailInput) ?>">
                        </div>
                    </div>
                    <div class="actions"><button class="btn-primary" type="submit">Link New Device</button></div>
                </form>
            </section>
        <?php endif; ?>

        <?php if ($view === 'feedback'): ?>
            <section class="panel">
                <h2 style="margin-top:0;">Write a Feedback</h2>
                <div class="msg msg-info">Your device change request was denied. Review the admin feedback and submit a clearer reason from the device change page.</div>
                <div class="actions"><a class="btn-primary" style="text-decoration:none; display:inline-block;" href="?view=device_change">Send New Request</a></div>
            </section>
        <?php endif; ?>

        <?php if ($view === 'admin'): ?>
            <section class="panel">
                <?php if ($adminMessage !== ''): ?><div class="msg msg-success"><?= htmlspecialchars($adminMessage) ?></div><?php endif; ?>
                <?php if ($errorMessage !== ''): ?><div class="msg msg-error"><?= htmlspecialchars($errorMessage) ?></div><?php endif; ?>

                <?php if (!isAdminLoggedIn()): ?>
                    <h2 style="margin-top:0;">Login</h2>
                    <form method="post">
                        <input type="hidden" name="action" value="admin_login">
                        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                        <div class="grid">
                            <div class="field">
                                <label for="username">Username</label>
                                <input id="username" name="username" required value="admin">
                            </div>
                            <div class="field">
                                <label for="password">Password</label>
                                <input type="password" id="password" name="password" required placeholder="admin123">
                            </div>
                        </div>
                        <div class="actions"><button class="btn-primary" type="submit">Go to Admin Dashboard</button></div>
                    </form>
                <?php else: ?>
                    <div class="right">
                        <form method="post">
                            <input type="hidden" name="action" value="admin_logout">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                            <button class="btn-secondary" type="submit">Logout</button>
                        </form>
                    </div>
                    <h2 style="margin-top:0;">Admin Dashboard</h2>
                    <div class="cards">
                        <div class="metric"><strong><?= count($applicationStore['applications']) ?></strong><span class="small">Total Applications</span></div>
                        <div class="metric"><strong><?= $counts['pending'] ?></strong><span class="small">New / Pending</span></div>
                        <div class="metric"><strong><?= $counts['accepted'] ?> / <?= $counts['refused'] ?></strong><span class="small">Accepted / Rejected</span></div>
                    </div>

                    <div class="split" style="margin-top:18px;">
                        <div>
                            <h3>View Application</h3>
                            <form method="get">
                                <input type="hidden" name="view" value="admin">
                                <div class="grid">
                                    <div class="field">
                                        <label for="filter">Filter</label>
                                        <select id="filter" name="filter">
                                            <?php foreach (['all' => 'All', 'pending' => 'Pending', 'accepted' => 'Accepted', 'refused' => 'Rejected'] as $key => $label): ?>
                                                <option value="<?= htmlspecialchars($key) ?>" <?= $adminFilter === $key ? 'selected' : '' ?>><?= htmlspecialchars($label) ?></option>
                                            <?php endforeach; ?>
                                        </select>
                                    </div>
                                    <div class="field">
                                        <label for="q">Search</label>
                                        <input id="q" name="q" value="<?= htmlspecialchars($adminSearch) ?>" placeholder="Name, email, position">
                                    </div>
                                </div>
                                <div class="actions"><button class="btn-secondary" type="submit">Search / Filter</button></div>
                            </form>
                        </div>
                        <div>
                            <h3>Device Change Requests</h3>
                            <?php foreach (array_reverse($applicationStore['device_change_requests']) as $request): ?>
                                <?php if (!is_array($request)) { continue; } ?>
                                <div class="device-item">
                                    <strong><?= htmlspecialchars((string) ($request['email'] ?? '')) ?></strong>
                                    <div class="small">Status: <?= htmlspecialchars(applicationStatusLabel((string) ($request['status'] ?? 'pending'))) ?></div>
                                    <div class="small"><?= htmlspecialchars((string) ($request['reason'] ?? '')) ?></div>
                                    <?php if ((string) ($request['status'] ?? '') === 'accepted' && !empty($request['change_token'])): ?>
                                        <div class="readonly"><?= htmlspecialchars(employeeBaseUrl() . '?view=device_link&device_token=' . rawurlencode((string) $request['change_token'])) ?></div>
                                    <?php endif; ?>
                                    <?php if ((string) ($request['status'] ?? 'pending') === 'pending'): ?>
                                        <form method="post">
                                            <input type="hidden" name="action" value="review_device_change">
                                            <input type="hidden" name="request_id" value="<?= htmlspecialchars((string) ($request['request_id'] ?? '')) ?>">
                                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                                            <div class="field" style="margin-top:10px;">
                                                <label>Feedback</label>
                                                <textarea name="admin_feedback" maxlength="1200"></textarea>
                                            </div>
                                            <div class="actions">
                                                <button class="btn-primary" name="decision" value="accepted" type="submit">Accept</button>
                                                <button class="btn-danger" name="decision" value="refused" type="submit">Deny</button>
                                            </div>
                                        </form>
                                    <?php endif; ?>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    </div>

                    <div class="table-wrap" style="margin-top:18px;">
                        <table>
                            <thead><tr><th>Applicant</th><th>Position</th><th>Status</th><th>Submitted</th><th>Action</th></tr></thead>
                            <tbody>
                            <?php foreach (array_reverse($applicationStore['applications']) as $application): ?>
                                <?php
                                    if (!is_array($application)) { continue; }
                                    $status = (string) ($application['status'] ?? 'pending');
                                    $haystack = strtolower((string) ($application['name'] ?? '') . ' ' . (string) ($application['email'] ?? '') . ' ' . (string) ($application['position'] ?? '') . ' ' . (string) ($application['position_title'] ?? ''));
                                    if ($adminFilter !== 'all' && $status !== $adminFilter) { continue; }
                                    if ($adminSearch !== '' && strpos($haystack, strtolower($adminSearch)) === false) { continue; }
                                ?>
                                <tr>
                                    <td><strong><?= htmlspecialchars((string) ($application['name'] ?? '')) ?></strong><div class="small"><?= htmlspecialchars((string) ($application['email'] ?? '')) ?></div></td>
                                    <td><?= htmlspecialchars((string) ($application['position_title'] ?? positionTitle((string) ($application['position'] ?? '')))) ?></td>
                                    <td><span class="status status-<?= htmlspecialchars($status) ?>"><?= htmlspecialchars(applicationStatusLabel($status)) ?></span></td>
                                    <td><?= htmlspecialchars((string) ($application['submitted_at'] ?? '')) ?></td>
                                    <td><a class="btn-secondary" style="text-decoration:none; display:inline-block;" href="?view=admin&application=<?= urlencode((string) ($application['application_id'] ?? '')) ?>">View Details</a></td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>

                    <?php if (is_array($selectedApplication)): ?>
                        <section class="panel" style="box-shadow:none; border:1px solid var(--line); margin-top:18px;">
                            <h2 style="margin-top:0;">Review Application</h2>
                            <div class="grid">
                                <?php
                                    $selectedPhone = $selectedApplication['phone'] ?? '';
                                    $selectedPhoneText = is_array($selectedPhone)
                                        ? (string) ($selectedPhone['full_number'] ?? '')
                                        : (string) $selectedPhone;
                                ?>
                                <div><div class="meta-label">Personal Info</div><div class="readonly"><?= htmlspecialchars((string) ($selectedApplication['name'] ?? '')) ?><br><?= htmlspecialchars((string) ($selectedApplication['email'] ?? '')) ?><br><?= htmlspecialchars($selectedPhoneText) ?></div></div>
                                <div><div class="meta-label">Experience / Notes</div><div class="readonly"><?= nl2br(htmlspecialchars((string) ($selectedApplication['cv_text'] ?? 'No notes provided.'))) ?><?php if (!empty($selectedApplication['cv_file']['path'])): ?><br><a href="<?= htmlspecialchars((string) $selectedApplication['cv_file']['path']) ?>" target="_blank">Open uploaded CV</a><?php else: ?><br><span class="small">CV was not required for this role.</span><?php endif; ?></div></div>
                            </div>
                            <?php if ((string) ($selectedApplication['status'] ?? 'pending') === 'pending'): ?>
                                <h3>Make Decision</h3>
                                <form method="post">
                                    <input type="hidden" name="action" value="review_application">
                                    <input type="hidden" name="application_id" value="<?= htmlspecialchars((string) ($selectedApplication['application_id'] ?? '')) ?>">
                                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                                    <div class="field">
                                        <label for="admin-notes">Notes (optional)</label>
                                        <textarea id="admin-notes" name="admin_notes" maxlength="1200"></textarea>
                                    </div>
                                    <div class="actions">
                                        <button class="btn-primary" name="decision" value="accepted" type="submit">Accept</button>
                                        <button class="btn-danger" name="decision" value="refused" type="submit">Reject</button>
                                    </div>
                                </form>
                            <?php else: ?>
                                <div class="msg msg-info" style="margin-top:14px;">Notify Application: status has been updated to <?= htmlspecialchars(applicationStatusLabel((string) ($selectedApplication['status'] ?? 'pending'))) ?>.</div>
                                <?php if (!empty($selectedApplication['status_token'])): ?>
                                    <div class="readonly"><?= htmlspecialchars(employeeStatusUrl((string) $selectedApplication['status_token'])) ?></div>
                                <?php endif; ?>
                            <?php endif; ?>
                        </section>
                    <?php endif; ?>
                <?php endif; ?>
            </section>
        <?php endif; ?>

        <?php if ($view === 'attendance'): ?>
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

            <?php if (!$showAttendancePage && !is_array($acceptedApplication)): ?>
                <h2 style="margin-top:0;">Attendance Opens After Acceptance</h2>
                <div class="msg msg-info">Submit your application first. After admin accepts it, this page opens from the Starting Button sent to the employee.</div>
                <div class="actions">
                    <a class="btn-primary" style="text-decoration:none; display:inline-block;" href="employee.php?view=apply">Go to Application</a>
                </div>
            <?php elseif (!$showAttendancePage): ?>
                <?php $hasAcceptedLink = is_array($acceptedApplication) && !empty($acceptedApplication['acceptance_token']); ?>
                <h2 style="margin-top:0;"><?= $hasAcceptedLink ? 'Preparing Attendance Page' : 'First-Time Device Linking' ?></h2>
                <?php if ($hasAcceptedLink): ?>
                    <div class="msg msg-info">Your application is accepted. The system is linking this approved device and opening attendance automatically.</div>
                <?php endif; ?>
                <div class="grid">
                    <?php if (!$hasAcceptedLink): ?>
                        <div class="field">
                            <label for="email">Email</label>
                            <input type="email" id="email" name="email" form="register-form" required maxlength="120" value="<?= htmlspecialchars($emailInput) ?>" placeholder="name@example.com">
                        </div>
                    <?php else: ?>
                        <input type="hidden" name="email" form="register-form" value="<?= htmlspecialchars((string) ($acceptedApplication['email'] ?? '')) ?>">
                        <input type="hidden" name="accepted_link_token" form="register-form" value="<?= htmlspecialchars((string) ($acceptedApplication['acceptance_token'] ?? '')) ?>">
                    <?php endif; ?>
                    <div class="field">
                        <div class="meta-label">Device Security</div>
                        <div class="readonly"><?= $hasAcceptedLink ? 'This approved device will be linked automatically for attendance.' : 'Use your work email on this device only. Once this device is linked to your email, no other email can be used on it.' ?></div>
                    </div>
                </div>

                <form method="post" id="register-form" <?= $hasAcceptedLink ? 'data-auto-submit="1"' : '' ?>>
                    <input type="hidden" name="action" value="recognize">
                    <input type="hidden" name="signals" class="signals-field">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                    <?php if (!$hasAcceptedLink): ?>
                        <div class="actions">
                            <button class="btn-primary" type="submit">Link This Device</button>
                        </div>
                    <?php endif; ?>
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
                    <div>
                        <div class="meta-label">Current IP Address</div>
                        <div class="readonly"><?= htmlspecialchars(getClientIp()) ?></div>
                    </div>
                </div>

                <div class="device-item">
                    <strong>Today Status</strong>
                    <div class="small">Today UTC Date: <?= htmlspecialchars(gmdate('Y-m-d')) ?></div>
                    <div class="small">Check-in Time: <?= htmlspecialchars((string) ($todayAttendance['check_in_utc'] ?? 'Not recorded yet')) ?></div>
                    <div class="small">Check-out Time: <?= htmlspecialchars((string) ($todayAttendance['check_out_utc'] ?? 'Not recorded yet')) ?></div>
                    <?php if (!empty($todayAttendance['check_in_location']) && is_array($todayAttendance['check_in_location'])): ?>
                        <?php $checkInLocation = $todayAttendance['check_in_location']; ?>
                        <div class="small">Check-in Location: <?= htmlspecialchars((string) ($checkInLocation['lat'] ?? '')) ?>, <?= htmlspecialchars((string) ($checkInLocation['lng'] ?? '')) ?> - <?= htmlspecialchars((string) ($checkInLocation['distance_meters'] ?? '')) ?>m from work</div>
                        <?php if (!empty($checkInLocation['map_url'])): ?><div class="small"><a href="<?= htmlspecialchars((string) $checkInLocation['map_url']) ?>" target="_blank" rel="noopener">Open check-in location on map</a></div><?php endif; ?>
                    <?php endif; ?>
                    <?php if (!empty($todayAttendance['check_out_location']) && is_array($todayAttendance['check_out_location'])): ?>
                        <?php $checkOutLocation = $todayAttendance['check_out_location']; ?>
                        <div class="small">Check-out Location: <?= htmlspecialchars((string) ($checkOutLocation['lat'] ?? '')) ?>, <?= htmlspecialchars((string) ($checkOutLocation['lng'] ?? '')) ?> - <?= htmlspecialchars((string) ($checkOutLocation['distance_meters'] ?? '')) ?>m from work</div>
                        <?php if (!empty($checkOutLocation['map_url'])): ?><div class="small"><a href="<?= htmlspecialchars((string) $checkOutLocation['map_url']) ?>" target="_blank" rel="noopener">Open check-out location on map</a></div><?php endif; ?>
                    <?php endif; ?>
                </div>

                <div class="location-check" id="location-check" data-state="checking">
                    <strong id="location-title">Checking work location...</strong>
                    <div class="small" id="location-copy">Allow location access so the system can confirm whether you are at the location before attendance.</div>
                    <div class="small" id="location-details"></div>
                    <div class="location-map" id="location-map">
                        <iframe id="location-map-frame" title="Current attendance location" loading="lazy" referrerpolicy="no-referrer-when-downgrade"></iframe>
                    </div>
                </div>

                <form method="post">
                    <input type="hidden" name="action" value="mark_attendance">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                    <input type="hidden" name="location_lat" class="location-lat-field">
                    <input type="hidden" name="location_lng" class="location-lng-field">
                    <input type="hidden" name="location_accuracy" class="location-accuracy-field">
                    <div class="actions">
                        <button class="btn-primary attendance-button" type="submit" <?= !empty($todayAttendance['check_in_utc']) ? 'disabled' : '' ?>>Record Check-in</button>
                    </div>
                </form>

                <form method="post">
                    <input type="hidden" name="action" value="mark_checkout">
                    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrfToken) ?>">
                    <input type="hidden" name="location_lat" class="location-lat-field">
                    <input type="hidden" name="location_lng" class="location-lng-field">
                    <input type="hidden" name="location_accuracy" class="location-accuracy-field">
                    <div class="actions" style="margin-top:10px;">
                        <button class="btn-secondary attendance-button" type="submit" <?= empty($todayAttendance['check_in_utc']) || !empty($todayAttendance['check_out_utc']) ? 'disabled' : '' ?>>Record Check-out</button>
                    </div>
                </form>

            <?php endif; ?>
        </section>
        <?php endif; ?>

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
                        <div class="meta-label">IP Address</div>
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
                            <div class="small">IP Address: <?= htmlspecialchars(ipPattern((string) ($row['ip'] ?? ''))) ?></div>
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
                        <div class="small">Last IP Address: <?= htmlspecialchars(ipPattern((string) ($device['last_ip'] ?? ''))) ?></div>
                    </div>
                <?php endforeach; ?>
            </section>
        <?php endif; ?>
    </div>

    <script>
        (function () {
            var positionRequirements = <?= json_encode(array_map(static function (array $position): array {
                return [
                    'title' => (string) $position['title'],
                    'requires_cv' => (bool) $position['requires_cv'],
                    'requirements' => (array) $position['requirements'],
                ];
            }, restaurantPositions()), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) ?>;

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
            var registerForm = document.getElementById("register-form");
            if (registerForm && registerForm.dataset.autoSubmit === "1") {
                registerForm.submit();
            }
            var positionSelect = document.getElementById("position");
            var requirementsBox = document.getElementById("position-requirements");
            var cvFile = document.getElementById("cv-file");
            var cvText = document.getElementById("cv-text");
            var cvTextLabel = document.getElementById("cv-text-label");
            var cvTextHelp = document.getElementById("cv-text-help");
            var cvOnlyBlocks = document.querySelectorAll(".cv-only");
            function updatePositionRequirements() {
                if (!positionSelect || !requirementsBox) return;
                var selected = positionRequirements[positionSelect.value];
                if (!selected) {
                    requirementsBox.style.display = "none";
                    requirementsBox.innerHTML = "";
                    if (cvFile) cvFile.required = false;
                    if (cvText) cvText.required = false;
                    return;
                }
                requirementsBox.style.display = "block";
                requirementsBox.innerHTML = "<strong>" + selected.title + " Requirements</strong><ul>" +
                    selected.requirements.map(function (item) {
                        return "<li>" + item.replace(/[&<>'\"]/g, function (char) {
                            return {"&":"&amp;","<":"&lt;",">":"&gt;","'":"&#39;","\"":"&quot;"}[char];
                        }) + "</li>";
                    }).join("") + "</ul>";
                cvOnlyBlocks.forEach(function (block) {
                    block.style.display = selected.requires_cv ? "flex" : "none";
                });
                if (cvFile) cvFile.required = !!selected.requires_cv;
                if (cvText) cvText.required = !!selected.requires_cv;
                if (cvTextLabel) cvTextLabel.textContent = selected.requires_cv ? "CV / Experience Summary" : "Additional Notes (optional)";
                if (cvTextHelp) {
                    cvTextHelp.textContent = selected.requires_cv
                        ? "Required for this role. Write real experience details. HTML, scripts, SQL-like commands, and random text are rejected."
                        : "CV is not required for this role. You can add optional notes about availability or previous restaurant work.";
                }
            }
            if (positionSelect) {
                positionSelect.addEventListener("change", updatePositionRequirements);
                updatePositionRequirements();
            }
            function distanceMeters(aLat, aLng, bLat, bLng) {
                var radius = 6371000;
                var toRad = function (value) { return value * Math.PI / 180; };
                var dLat = toRad(bLat - aLat);
                var dLng = toRad(bLng - aLng);
                var x = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
                    Math.cos(toRad(aLat)) * Math.cos(toRad(bLat)) *
                    Math.sin(dLng / 2) * Math.sin(dLng / 2);
                return radius * 2 * Math.atan2(Math.sqrt(x), Math.sqrt(1 - x));
            }
            var locationBox = document.getElementById("location-check");
            var attendanceButtons = document.querySelectorAll(".attendance-button");
            var locationDetails = document.getElementById("location-details");
            var locationMap = document.getElementById("location-map");
            var locationMapFrame = document.getElementById("location-map-frame");
            function setAttendanceButtonsEnabled(enabled) {
                attendanceButtons.forEach(function (button) {
                    if (button.dataset.originalDisabled === "1") return;
                    button.disabled = !enabled;
                });
            }
            attendanceButtons.forEach(function (button) {
                if (button.disabled) {
                    button.dataset.originalDisabled = "1";
                }
            });
            if (locationBox) {
                setAttendanceButtonsEnabled(false);
            }
            if (locationBox && navigator.geolocation) {
                navigator.geolocation.getCurrentPosition(function (position) {
                    var officeLat = <?= json_encode(WORK_LOCATION_LAT) ?>;
                    var officeLng = <?= json_encode(WORK_LOCATION_LNG) ?>;
                    var meters = distanceMeters(position.coords.latitude, position.coords.longitude, officeLat, officeLng);
                    var inside = meters <= <?= json_encode(WORK_LOCATION_RADIUS_METERS) ?>;
                    document.querySelectorAll(".location-lat-field").forEach(function (field) {
                        field.value = position.coords.latitude.toFixed(7);
                    });
                    document.querySelectorAll(".location-lng-field").forEach(function (field) {
                        field.value = position.coords.longitude.toFixed(7);
                    });
                    document.querySelectorAll(".location-accuracy-field").forEach(function (field) {
                        field.value = position.coords.accuracy ? String(Math.round(position.coords.accuracy * 10) / 10) : "";
                    });
                    locationBox.dataset.state = inside ? "inside" : "outside";
                    document.getElementById("location-title").textContent = inside ? "At the Location" : "Out of the Location";
                    document.getElementById("location-copy").textContent = inside
                        ? "Attended: you are within the allowed work location range."
                        : "Alert: You are out of the location.";
                    if (locationDetails) {
                        locationDetails.textContent =
                            "Current location: " + position.coords.latitude.toFixed(7) + ", " + position.coords.longitude.toFixed(7) +
                            " | Accuracy: " + Math.round(position.coords.accuracy || 0) + "m" +
                            " | Distance from work: " + Math.round(meters) + "m";
                    }
                    if (locationMap && locationMapFrame) {
                        locationMap.style.display = "block";
                        locationMapFrame.src = "https://www.google.com/maps?q=" +
                            encodeURIComponent(position.coords.latitude + "," + position.coords.longitude) +
                            "&z=17&output=embed";
                    }
                    setAttendanceButtonsEnabled(inside);
                }, function () {
                    locationBox.dataset.state = "outside";
                    document.getElementById("location-title").textContent = "Location not confirmed";
                    document.getElementById("location-copy").textContent = "Alert: You are out of the location or location permission was denied.";
                    if (locationDetails) {
                        locationDetails.textContent = "The system cannot record attendance until location permission is allowed.";
                    }
                    if (locationMap && locationMapFrame) {
                        locationMap.style.display = "none";
                        locationMapFrame.removeAttribute("src");
                    }
                    setAttendanceButtonsEnabled(false);
                }, { enableHighAccuracy: true, timeout: 8000, maximumAge: 60000 });
            } else if (locationBox) {
                locationBox.dataset.state = "outside";
                document.getElementById("location-title").textContent = "Location not supported";
                document.getElementById("location-copy").textContent = "Alert: You are out of the location.";
                if (locationDetails) {
                    locationDetails.textContent = "This browser does not support location verification.";
                }
                if (locationMap && locationMapFrame) {
                    locationMap.style.display = "none";
                    locationMapFrame.removeAttribute("src");
                }
                setAttendanceButtonsEnabled(false);
            }
            var autoForm = document.getElementById("auto-recognize-form");
            if (autoForm) autoForm.submit();
        })();
    </script>
</body>
</html>
