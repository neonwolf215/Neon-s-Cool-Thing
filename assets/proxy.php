<?php
declare(strict_types=1);

error_reporting(E_ALL);
ini_set('display_errors', '0');

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_start();
}
$_SESSION['nebula_cookies'] ??= [];

const NEBULA_CACHE_DIR       = __DIR__ . '/nebula_cache';
const NEBULA_PAGE_TTL        = 300;      // 5 minutes for HTML pages
const NEBULA_ASSET_TTL       = 86400;    // 24 hours for static assets
const NEBULA_CATALOG_TTL     = 1800;     // 30 minutes for merged game catalogs
const NEBULA_MAX_CACHE_BYTES = 10485760; // 10 MB max cached object
const NEBULA_TRIM_HTML       = true;

function getProxyCipherKey(): string {
    $envKey = getenv('NEON_PROXY_KEY');
    if (is_string($envKey) && $envKey !== '') {
        return hash('sha256', $envKey, true);
    }
    $_SESSION['neon_proxy_secret'] ??= bin2hex(random_bytes(32));
    return hash('sha256', $_SESSION['neon_proxy_secret'] . '|' . ($_SERVER['HTTP_HOST'] ?? 'local'), true);
}

function base64UrlEncode(string $bin): string {
    return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
}

function base64UrlDecode(string $b64url): ?string {
    if ($b64url === '') return null;
    $norm = strtr($b64url, '-_', '+/');
    $pad = strlen($norm) % 4;
    if ($pad > 0) {
        $norm .= str_repeat('=', 4 - $pad);
    }
    $decoded = base64_decode($norm, true);
    return $decoded === false ? null : $decoded;
}

function encryptProxyUrl(string $url): string {
    $key = getProxyCipherKey();
    $iv  = random_bytes(12);
    $tag = '';
    $cipher = openssl_encrypt($url, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($cipher === false || $tag === '') {
        return urlencode($url);
    }
    return base64UrlEncode($iv) . '.' . base64UrlEncode($tag) . '.' . base64UrlEncode($cipher);
}

function decryptProxyUrl(string $token): ?string {
    $parts = explode('.', trim($token));
    if (count($parts) !== 3) {
        return null;
    }
    $iv     = base64UrlDecode($parts[0]);
    $tag    = base64UrlDecode($parts[1]);
    $cipher = base64UrlDecode($parts[2]);
    if ($iv === null || $tag === null || $cipher === null || strlen($iv) !== 12 || strlen($tag) !== 16) {
        return null;
    }
    $plain = openssl_decrypt($cipher, 'aes-256-gcm', getProxyCipherKey(), OPENSSL_RAW_DATA, $iv, $tag, '');
    return $plain === false ? null : $plain;
}

function buildEncryptedProxyLink(string $scriptPath, string $targetUrl, bool $isAsset = false): string {
    $token = encryptProxyUrl($targetUrl);
    $qs = 'e=' . rawurlencode($token);
    if ($isAsset) {
        $qs .= '&asset=1';
    }
    return $scriptPath . '?' . $qs;
}

$scriptPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$safeScriptPath = htmlspecialchars($scriptPath, ENT_QUOTES, 'UTF-8');
$actionParam = $_GET['action'] ?? '';
$encryptedParam = $_GET['e'] ?? '';
$targetParam = $_GET['url'] ?? '';
if ($encryptedParam !== '') {
    $decrypted = decryptProxyUrl((string) $encryptedParam);
    if ($decrypted !== null) {
        $targetParam = $decrypted;
    } else {
        $targetParam = '';
    }
}

function toJsDelivrUrl(string $url): string {
    $url = trim($url);

    if (preg_match('#^https?://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$#i', $url, $m)) {
        return "https://cdn.jsdelivr.net/gh/{$m[1]}/{$m[2]}@{$m[3]}/{$m[4]}";
    }

    if (preg_match('#^https?://github\.com/([^/]+)/([^/]+)/(?:blob|raw)/([^/]+)/(.+)$#i', $url, $m)) {
        return "https://cdn.jsdelivr.net/gh/{$m[1]}/{$m[2]}@{$m[3]}/{$m[4]}";
    }

    if (preg_match('#^https?://github\.com/([^/]+)/([^/]+)/tree/([^/]+)(?:/(.*))?$#i', $url, $m)) {
        $sub = isset($m[4]) && $m[4] !== '' ? '/' . ltrim($m[4], '/') : '/';
        return "https://cdn.jsdelivr.net/gh/{$m[1]}/{$m[2]}@{$m[3]}{$sub}";
    }

    if (preg_match('#^https?://github\.com/([^/]+)/([^/]+)/?$#i', $url, $m)) {
        return "https://cdn.jsdelivr.net/gh/{$m[1]}/{$m[2]}/";
    }

    return $url;
}

function isPrivateOrReservedIp(string $ip): bool {
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
    }
    return true;
}

function isSafeTargetUrl(string $url): bool {
    $parts = parse_url($url);
    if (!$parts || empty($parts['scheme']) || empty($parts['host'])) {
        return false;
    }
    $scheme = strtolower($parts['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        return false;
    }
    $host = strtolower(trim($parts['host'], '[]'));
    if ($host === 'localhost' || str_ends_with($host, '.localhost') || str_ends_with($host, '.local')) {
        return false;
    }
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        return !isPrivateOrReservedIp($host);
    }
    $records = @dns_get_record($host, DNS_A + DNS_AAAA);
    if (is_array($records)) {
        foreach ($records as $rec) {
            $addr = $rec['ip'] ?? ($rec['ipv6'] ?? null);
            if ($addr && isPrivateOrReservedIp($addr)) {
                return false;
            }
        }
    }
    return true;
}

function getOriginKey(string $url): ?string {
    $p = parse_url($url);
    if (!$p || empty($p['scheme']) || empty($p['host'])) {
        return null;
    }
    return strtolower($p['scheme']) . '://' . strtolower($p['host']) . (isset($p['port']) ? ':' . $p['port'] : '');
}

function getOriginCookieHeader(string $url): string {
    $origin = getOriginKey($url);
    if (!$origin) return '';
    $jar = $_SESSION['nebula_cookies'][$origin] ?? [];
    if (empty($jar)) return '';
    $pairs = [];
    foreach ($jar as $k => $v) {
        $pairs[] = $k . '=' . $v;
    }
    return implode('; ', $pairs);
}

function storeResponseCookies(string $url, array $responseHeaders): void {
    $origin = getOriginKey($url);
    if (!$origin) return;
    $_SESSION['nebula_cookies'][$origin] ??= [];
    foreach ($responseHeaders as $hdr) {
        if (stripos($hdr, 'Set-Cookie:') === 0) {
            $first = explode(';', trim(substr($hdr, 11)), 2)[0];
            $eq = strpos($first, '=');
            if ($eq !== false) {
                $name = trim(substr($first, 0, $eq));
                $val  = trim(substr($first, $eq + 1));
                if ($name !== '') {
                    $_SESSION['nebula_cookies'][$origin][$name] = $val;
                }
            }
        }
    }
}

function getCachePaths(string $url, bool $isAsset): array {
    $key = hash('sha256', ($isAsset ? 'asset:' : 'page:') . $url);
    return [
        'body' => NEBULA_CACHE_DIR . '/' . $key . '.bin',
        'meta' => NEBULA_CACHE_DIR . '/' . $key . '.json',
    ];
}

function readCache(string $url, bool $isAsset, bool $allowStale = false): ?array {
    if (!is_dir(NEBULA_CACHE_DIR)) {
        return null;
    }
    $paths = getCachePaths($url, $isAsset);
    if (!is_file($paths['body']) || !is_file($paths['meta'])) {
        return null;
    }
    $meta = json_decode((string) @file_get_contents($paths['meta']), true);
    if (!is_array($meta) || empty($meta['expires_at'])) {
        return null;
    }
    $expiresAt = (int) $meta['expires_at'];
    $isExpired = time() > $expiresAt;
    if ($isExpired && !$allowStale) {
        @unlink($paths['body']);
        @unlink($paths['meta']);
        return null;
    }
    $body = @file_get_contents($paths['body']);
    if ($body === false) {
        return null;
    }
    return [
        'ok'          => true,
        'body'        => $body,
        'contentType' => (string) ($meta['contentType'] ?? 'application/octet-stream'),
        'finalUrl'    => (string) ($meta['finalUrl'] ?? $url),
        'expiresAt'   => $expiresAt,
        'fromCache'   => true,
        'stale'       => $isExpired,
    ];
}

function writeCache(string $url, bool $isAsset, array $entry): void {
    if (strlen($entry['body']) > NEBULA_MAX_CACHE_BYTES) {
        return;
    }
    if (!is_dir(NEBULA_CACHE_DIR) && !@mkdir(NEBULA_CACHE_DIR, 0750, true)) {
        return;
    }
    $ttl = $isAsset ? NEBULA_ASSET_TTL : NEBULA_PAGE_TTL;
    $expiresAt = time() + $ttl;
    $paths = getCachePaths($url, $isAsset);
    $meta = [
        'expires_at'  => $expiresAt,
        'contentType' => $entry['contentType'],
        'finalUrl'    => $entry['finalUrl'],
    ];
    @file_put_contents($paths['body'], $entry['body'], LOCK_EX);
    @file_put_contents($paths['meta'], json_encode($meta), LOCK_EX);
}

function attemptFetch(string $url, string $method = 'GET', string $postData = '', string $postContentType = ''): array {
    $url = toJsDelivrUrl($url);
    if (!isSafeTargetUrl($url)) {
        return ['ok' => false, 'error' => 'Blocked unsafe or private destination'];
    }

    $headers = [
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,application/json,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language: en-US,en;q=0.9",
        "Upgrade-Insecure-Requests: 1",
        "Referer: " . $url
    ];

    $cookieHdr = getOriginCookieHeader($url);
    if ($cookieHdr !== '') {
        $headers[] = "Cookie: " . $cookieHdr;
    }

    $err = 'Connection failed';
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        $reqHeaders = $headers;
        if ($method === 'POST' && $postContentType !== '') {
            $reqHeaders[] = "Content-Type: " . $postContentType;
        }
        $respHeaders = [];
        $opts = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS      => 6,
            CURLOPT_TIMEOUT        => 12,
            CURLOPT_CONNECTTIMEOUT => 6,
            CURLOPT_ENCODING       => '',
            CURLOPT_HTTPHEADER     => $reqHeaders,
            CURLOPT_HEADERFUNCTION => function ($ch, $headerLine) use (&$respHeaders) {
                $trimmed = trim($headerLine);
                if ($trimmed !== '') {
                    $respHeaders[] = $trimmed;
                }
                return strlen($headerLine);
            },
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2
        ];
        if ($method === 'POST' && $postData !== '') {
            $opts[CURLOPT_POST] = true;
            $opts[CURLOPT_POSTFIELDS] = $postData;
        }
        curl_setopt_array($ch, $opts);
        $body = curl_exec($ch);
        $err  = curl_error($ch) ?: $err;
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $ct   = curl_getinfo($ch, CURLINFO_CONTENT_TYPE) ?: 'application/octet-stream';
        $eff  = curl_getinfo($ch, CURLINFO_EFFECTIVE_URL) ?: $url;
        curl_close($ch);

        if ($body !== false && $body !== '' && $code >= 200 && $code < 400 && isSafeTargetUrl($eff)) {
            storeResponseCookies($eff, $respHeaders);
            return ['ok' => true, 'body' => $body, 'contentType' => $ct, 'finalUrl' => $eff];
        }
        if ($code >= 400) {
            $err = 'Upstream HTTP status ' . $code;
        }
    }

    $streamHeaders = $headers;
    $streamHeaders[] = "Accept-Encoding: identity";
    if ($method === 'POST' && $postContentType !== '') {
        $streamHeaders[] = "Content-Type: " . $postContentType;
    }

    $httpOpts = [
        'method'          => $method,
        'header'          => implode("\r\n", $streamHeaders) . "\r\n",
        'timeout'         => 12,
        'follow_location' => 1,
        'max_redirects'   => 6,
        'ignore_errors'   => true
    ];
    if ($method === 'POST' && $postData !== '') {
        $httpOpts['content'] = $postData;
    }

    $ctx = stream_context_create([
        'http' => $httpOpts,
        'ssl'  => ['verify_peer' => true, 'verify_peer_name' => true]
    ]);

    $body = @file_get_contents($url, false, $ctx);
    if ($body !== false && $body !== '') {
        $ct = 'application/octet-stream';
        $respHeaders = $http_response_header ?? [];
        foreach ($respHeaders as $hdr) {
            if (stripos($hdr, 'Content-Type:') === 0) {
                $ct = trim(substr($hdr, 13));
            }
        }
        storeResponseCookies($url, $respHeaders);
        return ['ok' => true, 'body' => $body, 'contentType' => $ct, 'finalUrl' => $url];
    }

    return ['ok' => false, 'error' => $err];
}

function getFallbackGameCards(): array {
    return [
        [
            'title'  => 'UGS Assets Repository',
            'genre'  => 'GitHub Repo',
            'source' => 'UGS GitHub',
            'url'    => 'https://cdn.jsdelivr.net/gh/genizy/UGS-Assets@main/',
            'card'   => '',
        ],
        [
            'title'  => 'GN-Math Repository',
            'genre'  => 'GitHub Repo',
            'source' => 'GN-Math GitHub',
            'url'    => 'https://cdn.jsdelivr.net/gh/gn-math/gn-math.github.io@main/',
            'card'   => '',
        ],
    ];
}

function prettifyGameTitle(string $fileOrLabel): string {
    $name = preg_replace('#\.(html?|php|js|json)$#i', '', basename($fileOrLabel)) ?? $fileOrLabel;
    $name = preg_replace('/^cl(?=[A-Z0-9])/i', '', $name) ?? $name;
    $name = str_replace(['-', '_'], ' ', $name);
    $name = preg_replace('/([a-z])([A-Z])/', '$1 $2', $name) ?? $name;
    $name = trim(preg_replace('/\s+/', ' ', $name) ?? $name);
    return $name !== '' ? ucwords($name) : $fileOrLabel;
}

function normalizeGameItems($decoded, string $sourceName, string $baseUrl, string $coverBase = ''): array {
    $items = [];
    if (!is_array($decoded)) {
        return $items;
    }
    $list = isset($decoded['games']) && is_array($decoded['games'])
        ? $decoded['games']
        : (array_is_list($decoded) ? $decoded : []);

    foreach ($list as $entry) {
        if (!is_array($entry)) continue;
        $title = trim((string) ($entry['title'] ?? $entry['name'] ?? ''));
        $rawUrl = trim((string) ($entry['url'] ?? $entry['link'] ?? $entry['path'] ?? $entry['file'] ?? ''));
        if ($rawUrl === '') continue;
        if ($title === '') {
            $title = prettifyGameTitle($rawUrl);
        }

        if (!preg_match('#^https?://#i', $rawUrl)) {
            $rawUrl = rtrim($baseUrl, '/') . '/' . ltrim($rawUrl, '/');
        }
        $rawUrl = toJsDelivrUrl($rawUrl);
        if (!isSafeTargetUrl($rawUrl)) continue;

        $rawCard = trim((string) ($entry['card'] ?? $entry['cover'] ?? $entry['image'] ?? $entry['img'] ?? $entry['thumbnail'] ?? $entry['icon'] ?? ''));
        if ($rawCard !== '' && !preg_match('#^https?://#i', $rawCard) && $coverBase !== '') {
            $rawCard = rtrim($coverBase, '/') . '/' . ltrim($rawCard, '/');
        }
        $rawCard = $rawCard !== '' ? toJsDelivrUrl($rawCard) : '';
        if ($rawCard !== '' && !isSafeTargetUrl($rawCard)) {
            $rawCard = '';
        }

        $genre = trim((string) ($entry['genre'] ?? $entry['category'] ?? $entry['description'] ?? 'GitHub Game'));
        $items[] = [
            'title'  => $title,
            'genre'  => $genre !== '' ? $genre : 'GitHub Game',
            'source' => $sourceName,
            'url'    => $rawUrl,
            'card'   => $rawCard,
        ];
    }
    return $items;
}

function expandJsDelivrRepoFiles(string $jsDelivrDirUrl, string $sourceName, string $coverBase = ''): array {
    if (!preg_match('#^https?://cdn\.jsdelivr\.net/gh/([^/]+)/([^/@]+)(?:@([^/]+))?/?(.*)?$#i', $jsDelivrDirUrl, $m)) {
        return [];
    }
    $owner = $m[1];
    $repo  = $m[2];
    $ref   = isset($m[3]) && $m[3] !== '' ? $m[3] : 'main';
    $prefix = isset($m[4]) && $m[4] !== '' ? trim($m[4], '/') . '/' : '';

    $apiUrl = "https://data.jsdelivr.net/v1/package/gh/{$owner}/{$repo}@{$ref}";
    $resp = attemptFetch($apiUrl, 'GET');
    if (!$resp['ok']) {
        return [];
    }
    $data = json_decode($resp['body'], true);
    if (!is_array($data) || empty($data['files']) || !is_array($data['files'])) {
        return [];
    }

    $allFiles = [];
    $imageMap = [];

    $walk = function (array $nodes, string $curPath) use (&$walk, &$allFiles, &$imageMap): void {
        foreach ($nodes as $node) {
            if (!is_array($node)) continue;
            $type = $node['type'] ?? '';
            $name = trim((string) ($node['name'] ?? ''));
            if ($name === '') continue;
            $rel = $curPath . $name;
            if ($type === 'directory' && isset($node['files']) && is_array($node['files'])) {
                $walk($node['files'], $rel . '/');
            } elseif ($type === 'file') {
                $allFiles[] = $rel;
                $slug = strtolower((string) pathinfo($rel, PATHINFO_FILENAME));
                $ext  = strtolower((string) pathinfo($rel, PATHINFO_EXTENSION));
                if (in_array($ext, ['png', 'jpg', 'jpeg', 'webp', 'gif'], true) && $slug !== '') {
                    $imageMap[$slug] = $rel;
                }
            }
        }
    };

    $walk($data['files'], '');

    $items = [];
    foreach ($allFiles as $relFile) {
        if ($prefix !== '' && !str_starts_with($relFile, $prefix)) {
            continue;
        }
        $lower = strtolower($relFile);
        $baseLower = strtolower(basename($relFile));
        if (!str_ends_with($lower, '.html') || in_array($baseLower, ['index.html', '404.html'], true)) {
            continue;
        }

        $gameUrl = "https://cdn.jsdelivr.net/gh/{$owner}/{$repo}@{$ref}/" . ltrim($relFile, '/');
        if (!isSafeTargetUrl($gameUrl)) continue;

        $slug = strtolower((string) pathinfo($relFile, PATHINFO_FILENAME));
        $cleanSlug = preg_replace('/^cl/', '', $slug) ?? $slug;
        $cardUrl = '';
        if (isset($imageMap[$slug])) {
            $cardUrl = "https://cdn.jsdelivr.net/gh/{$owner}/{$repo}@{$ref}/" . ltrim($imageMap[$slug], '/');
        } elseif (isset($imageMap[$cleanSlug])) {
            $cardUrl = "https://cdn.jsdelivr.net/gh/{$owner}/{$repo}@{$ref}/" . ltrim($imageMap[$cleanSlug], '/');
        } elseif ($coverBase !== '') {
            $candidateCard = rtrim($coverBase, '/') . '/' . $cleanSlug . '.png';
            if (isSafeTargetUrl($candidateCard)) {
                $cardUrl = $candidateCard;
            }
        }

        $items[] = [
            'title'  => prettifyGameTitle($relFile),
            'genre'  => 'GitHub Game',
            'source' => $sourceName,
            'url'    => $gameUrl,
            'card'   => $cardUrl,
        ];
    }

    return $items;
}

function resolveGnMathPlaceholder(string $val, string $htmlBase, string $coverBase): string {
    $val = trim($val);
    if ($val === '') return '';
    $replaced = strtr($val, [
        '{HTML_URL}'  => rtrim($htmlBase, '/'),
        '{COVER_URL}' => rtrim($coverBase, '/'),
        '$HTML_URL'   => rtrim($htmlBase, '/'),
        '$COVER_URL'  => rtrim($coverBase, '/'),
    ]);
    if (preg_match('#^https?://#i', $replaced)) {
        return toJsDelivrUrl($replaced);
    }
    $cleanRel = ltrim($replaced, '/');
    if (preg_match('#\.(png|jpe?g|webp|gif|svg)$#i', $cleanRel)) {
        return toJsDelivrUrl(rtrim($coverBase, '/') . '/' . $cleanRel);
    }
    return toJsDelivrUrl(rtrim($htmlBase, '/') . '/' . $cleanRel);
}

function loadGnMathZonesItems(): array {
    $coverBase = 'https://cdn.jsdelivr.net/gh/gn-math/covers@main';
    $htmlBase  = 'https://cdn.jsdelivr.net/gh/gn-math/html@main';
    $zoneSources = [
        'https://cdn.jsdelivr.net/gh/gn-math/assets@main/zones.json',
        'https://cdn.jsdelivr.net/gh/gn-math/gn-math.github.io@main/zones.json',
        'https://cdn.jsdelivr.net/gh/gn-math/gn-math.github.io@main/json/zones.json',
    ];

    $zones = null;
    foreach ($zoneSources as $zonesUrl) {
        $resp = attemptFetch($zonesUrl, 'GET');
        if (!$resp['ok']) continue;
        $decoded = json_decode($resp['body'], true);
        $list = is_array($decoded) && isset($decoded['zones']) && is_array($decoded['zones'])
            ? $decoded['zones']
            : (is_array($decoded) ? $decoded : []);
        if (count($list) > 0) {
            $zones = $list;
            break;
        }
    }

    if (!is_array($zones)) {
        return [];
    }

    $items = [];
    foreach ($zones as $z) {
        if (!is_array($z)) continue;
        if ((string) ($z['id'] ?? '') === '-1') continue;

        $title = trim((string) ($z['name'] ?? $z['title'] ?? ''));
        $rawUrl = trim((string) ($z['url'] ?? $z['link'] ?? $z['path'] ?? ''));
        if ($title === '' || $rawUrl === '') continue;

        $resolvedUrl = resolveGnMathPlaceholder($rawUrl, $htmlBase, $coverBase);
        if (!isSafeTargetUrl($resolvedUrl)) continue;

        $rawCard = trim((string) ($z['cover'] ?? $z['img'] ?? $z['image'] ?? $z['icon'] ?? ''));
        $resolvedCard = $rawCard !== '' ? resolveGnMathPlaceholder($rawCard, $htmlBase, $coverBase) : '';
        if ($resolvedCard !== '' && !isSafeTargetUrl($resolvedCard)) {
            $resolvedCard = '';
        }

        $genre = trim((string) ($z['category'] ?? $z['genre'] ?? 'GN-Math Zone'));
        $items[] = [
            'title'  => $title,
            'genre'  => $genre !== '' ? $genre : 'GN-Math Zone',
            'source' => 'GN-Math GitHub',
            'url'    => $resolvedUrl,
            'card'   => $resolvedCard,
        ];
    }

    return $items;
}

function loadGugLibraryItems(): array {
    $gugBase = 'https://cdn.jsdelivr.net/gh/greeniYT/all-gug-links@latest/';
    $manifests = [
        'game.json' => ['source' => 'GUG Games', 'genre' => 'GUG Game'],
        'apps.json'  => ['source' => 'GUG Apps',  'genre' => 'GUG App'],
    ];

    $items = [];
    foreach ($manifests as $file => $meta) {
        $resp = attemptFetch('https://cdn.jsdelivr.net/gh/greeniYT/gug@latest/json/' . $file, 'GET');
        if (!$resp['ok']) continue;
        $decoded = json_decode($resp['body'], true);
        if (!is_array($decoded)) continue;
        $normalized = normalizeGameItems($decoded, $meta['source'], $gugBase, $gugBase);
        foreach ($normalized as $entry) {
            if ($entry['genre'] === 'GitHub Game') {
                $entry['genre'] = $meta['genre'];
            }
            $items[] = $entry;
        }
    }
    return $items;
}

function loadMergedGameCatalog(bool $forceRefresh = false): array {
    $cacheFile = NEBULA_CACHE_DIR . '/merged_games_gh_gug_gnmath_v4.json';
    if (!$forceRefresh && is_dir(NEBULA_CACHE_DIR) && is_file($cacheFile)) {
        $raw = @file_get_contents($cacheFile);
        if ($raw !== false) {
            $parsed = json_decode($raw, true);
            if (is_array($parsed) && !empty($parsed['expires_at']) && time() < (int) $parsed['expires_at'] && is_array($parsed['games']) && count($parsed['games']) > 0) {
                return $parsed['games'];
            }
        }
    }

    $githubRepos = [
        [
            'name'       => 'UGS GitHub',
            'repo'       => 'https://github.com/genizy/UGS-Assets',
            'base'       => 'https://cdn.jsdelivr.net/gh/genizy/UGS-Assets@main/',
            'cover_base' => 'https://cdn.jsdelivr.net/gh/genizy/UGS-Assets@main/',
        ],
        [
            'name'       => 'GN-Math GitHub',
            'repo'       => 'https://github.com/gn-math/gn-math.github.io',
            'base'       => 'https://cdn.jsdelivr.net/gh/gn-math/gn-math.github.io@main/',
            'cover_base' => 'https://cdn.jsdelivr.net/gh/gn-math/covers@main/',
        ],
    ];

    $merged = [];
    $seen = [];

    $addItems = function (array $items) use (&$merged, &$seen): void {
        foreach ($items as $g) {
            $key = strtolower($g['source'] . '|' . $g['title'] . '|' . $g['url']);
            if (!isset($seen[$key])) {
                $seen[$key] = true;
                $merged[] = $g;
            }
        }
    };

    $addItems(loadGugLibraryItems());
    $addItems(loadGnMathZonesItems());

    foreach ($githubRepos as $src) {
        $cdnUrl = toJsDelivrUrl($src['repo']);
        $addItems(expandJsDelivrRepoFiles($cdnUrl, $src['name'], $src['cover_base']));

        $manifestUrl = rtrim($cdnUrl, '/') . '/games.json';
        $resp = attemptFetch($manifestUrl, 'GET');
        if ($resp['ok']) {
            $decoded = json_decode($resp['body'], true);
            if (is_array($decoded)) {
                $addItems(normalizeGameItems($decoded, $src['name'], $src['base'], $src['cover_base']));
            }
        }
    }

    $addItems(getFallbackGameCards());

    if (!is_dir(NEBULA_CACHE_DIR)) {
        @mkdir(NEBULA_CACHE_DIR, 0750, true);
    }
    if (is_dir(NEBULA_CACHE_DIR)) {
        @file_put_contents(
            $cacheFile,
            json_encode(['expires_at' => time() + NEBULA_CATALOG_TTL, 'games' => $merged]),
            LOCK_EX
        );
    }

    return $merged;
}

if ($actionParam === 'games_catalog') {
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    $force = (($_GET['refresh'] ?? '') === '1');
    echo json_encode(['games' => loadMergedGameCatalog($force)]);
    exit;
}

if ($actionParam === 'seal_url') {
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    $rawTarget = trim((string) ($_GET['target'] ?? ''));
    $isAssetReq = (($_GET['asset'] ?? '') === '1');
    if ($rawTarget === '') {
        echo json_encode(['ok' => false]);
        exit;
    }
    echo json_encode([
        'ok'  => true,
        'url' => buildEncryptedProxyLink($scriptPath, $rawTarget, $isAssetReq),
    ]);
    exit;
}

function maybeSendNotModified(string $body, int $expiresAt, bool $isAsset): void {
    $ttl = $isAsset ? NEBULA_ASSET_TTL : NEBULA_PAGE_TTL;
    $etag = '"' . sha1($body) . '"';
    $lastMod = gmdate('D, d M Y H:i:s', max(0, $expiresAt - $ttl)) . ' GMT';

    header('ETag: ' . $etag);
    header('Last-Modified: ' . $lastMod);

    $ifNoneMatch = $_SERVER['HTTP_IF_NONE_MATCH'] ?? '';
    $ifModifiedSince = $_SERVER['HTTP_IF_MODIFIED_SINCE'] ?? '';

    if ($ifNoneMatch === $etag || ($ifModifiedSince !== '' && strtotime($ifModifiedSince) >= strtotime($lastMod))) {
        http_response_code(304);
        header('X-Nebula-Cache: 304');
        exit;
    }
}

function trimHtmlBytes(string $html): string {
    $protected = [];
    $masked = preg_replace_callback(
        '#<(pre|textarea|script|style)\b[^>]*>.*?</\1>#is',
        function ($m) use (&$protected) {
            $token = '___NEBULA_PROTECT_' . count($protected) . '___';
            $protected[$token] = $m[0];
            return $token;
        },
        $html
    );
    if (!is_string($masked)) {
        return $html;
    }
    $compact = preg_replace('#>\s+<#', '><', $masked);
    $compact = preg_replace('/[ \t]{2,}/', ' ', (string) $compact);
    return strtr((string) $compact, $protected);
}

if (trim((string) $targetParam) === '') {
    $presets = [
        ['name' => 'DuckDuckGo',   'sub' => 'Lite Search',  'icon' => 'D', 'url' => 'https://lite.duckduckgo.com/lite/'],
        ['name' => 'Wikipedia',    'sub' => 'Encyclopedia', 'icon' => 'W', 'url' => 'https://en.wikipedia.org'],
        ['name' => 'GUG Games',    'sub' => 'GUG Library',  'icon' => 'G', 'url' => 'https://cdn.jsdelivr.net/gh/greeniYT/gug@latest/json/game.json'],
        ['name' => 'UGS GitHub',   'sub' => 'GitHub Repo',  'icon' => 'U', 'url' => 'https://github.com/genizy/UGS-Assets'],
        ['name' => 'GN-Math Repo', 'sub' => 'GitHub Repo',  'icon' => 'M', 'url' => 'https://github.com/gn-math/gn-math.github.io'],
    ];
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Neon's Proxy</title>
  <link id="favicon" rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Ctext y='.9em' font-size='90'%3E%F0%9F%8C%90%3C/text%3E%3C/svg%3E" />
  <style>
    :root {
      --bg-deep: #060913;
      --bg-panel: rgba(15, 23, 42, 0.88);
      --bg-elevated: rgba(23, 35, 62, 0.94);
      --border: rgba(148, 163, 184, 0.16);
      --border-strong: rgba(56, 189, 248, 0.45);
      --accent: #38bdf8;
      --accent-soft: rgba(56, 189, 248, 0.14);
      --mint: #34d399;
      --mint-soft: rgba(52, 211, 153, 0.14);
      --text: #f8fafc;
      --muted: #94a3b8;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body {
      background: var(--bg-deep);
      color: var(--text);
      height: 100vh;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    .tab-strip {
      background: #050811;
      height: 40px;
      display: flex;
      align-items: flex-end;
      padding: 6px 12px 0;
      gap: 6px;
      border-bottom: 1px solid var(--border);
      user-select: none;
    }
    .window-dots { display: flex; gap: 6px; padding: 0 10px 11px 4px; align-items: center; }
    .dot { width: 10px; height: 10px; border-radius: 50%; opacity: 0.9; }
    .dot.r { background: #fb7185; }
    .dot.y { background: #fbbf24; }
    .dot.g { background: #34d399; }
    .tabs-container { display: flex; align-items: flex-end; gap: 5px; flex: 1; overflow-x: auto; scrollbar-width: none; }
    .tabs-container::-webkit-scrollbar { display: none; }
    .tab {
      background: rgba(15, 23, 42, 0.45);
      color: var(--muted);
      height: 33px;
      min-width: 145px;
      max-width: 225px;
      padding: 0 11px;
      border: 1px solid transparent;
      border-bottom: none;
      border-radius: 9px 9px 0 0;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
    }
    .tab:hover { background: rgba(23, 35, 62, 0.75); color: var(--text); }
    .tab.active {
      background: #0d1528;
      color: var(--text);
      font-weight: 600;
      border-color: var(--border);
    }
    .tab-title { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; }
    .tab-close {
      width: 17px; height: 17px; border-radius: 5px; border: none; background: transparent;
      color: var(--muted); font-size: 11px; display: flex; align-items: center; justify-content: center; cursor: pointer;
    }
    .tab-close:hover { background: rgba(255,255,255,0.14); color: #fff; }
    .new-tab-btn {
      width: 29px; height: 29px; margin-bottom: 3px; border-radius: 7px; border: 1px solid transparent;
      background: transparent; color: var(--muted); font-size: 18px; cursor: pointer;
      display: flex; align-items: center; justify-content: center;
    }
    .new-tab-btn:hover { background: rgba(23, 35, 62, 0.85); color: var(--text); border-color: var(--border); }
    .nav-bar {
      background: #0d1528;
      height: 50px;
      padding: 0 12px;
      display: flex;
      align-items: center;
      gap: 8px;
      border-bottom: 1px solid var(--border);
    }
    .nav-btn {
      width: 31px; height: 31px; border-radius: 8px; border: 1px solid transparent; background: transparent;
      color: var(--text); font-size: 14px; cursor: pointer; display: flex; align-items: center; justify-content: center;
    }
    .nav-btn:hover { background: rgba(255,255,255,0.07); border-color: var(--border); }
    .proxy-pill {
      display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px;
      border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.02em;
      background: var(--mint-soft); color: var(--mint); border: 1px solid rgba(52, 211, 153, 0.28);
      white-space: nowrap;
    }
    .omnibox {
      flex: 1; height: 34px; background: #060a14; border: 1px solid var(--border);
      border-radius: 999px; padding: 0 14px; display: flex; align-items: center; gap: 8px;
    }
    .omnibox:focus-within { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.14); }
    .omnibox .lock { color: var(--mint); font-size: 12px; }
    .omnibox input { flex: 1; background: transparent; border: none; color: var(--text); font-size: 13px; outline: none; }
    .pill-btn {
      background: rgba(15, 23, 42, 0.9); border: 1px solid var(--border); color: var(--muted);
      padding: 6px 12px; border-radius: 999px; font-size: 11px; font-weight: 600; cursor: pointer;
      white-space: nowrap;
    }
    .pill-btn.active, .pill-btn:hover { border-color: var(--border-strong); color: var(--text); background: var(--accent-soft); }
    .bookmarks-bar {
      background: #0b1222; height: 32px; padding: 0 12px; display: flex;
      align-items: center; gap: 6px; border-bottom: 1px solid var(--border); overflow-x: auto; scrollbar-width: none;
    }
    .bookmarks-bar::-webkit-scrollbar { display: none; }
    .bm-item {
      background: transparent; border: none; color: var(--muted); padding: 4px 9px;
      border-radius: 6px; font-size: 12px; cursor: pointer; display: flex; align-items: center; gap: 5px; white-space: nowrap;
    }
    .bm-item:hover { background: rgba(255,255,255,0.07); color: var(--text); }
    .bm-add { color: var(--accent); font-weight: 600; }
    .workspace {
      flex: 1; display: flex; min-height: 0; position: relative;
    }
    .nebula-sidebar {
      width: 176px; flex-shrink: 0; background: #090f1e; border-right: 1px solid var(--border);
      padding: 12px 8px; display: flex; flex-direction: column; gap: 6px;
    }
    .sidebar-label {
      font-size: 10px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase;
      color: var(--muted); padding: 4px 10px 2px;
    }
    .sidebar-btn {
      width: 100%; background: transparent; border: 1px solid transparent; color: var(--muted);
      padding: 9px 11px; border-radius: 9px; font-size: 13px; font-weight: 600;
      display: flex; align-items: center; gap: 9px; cursor: pointer; text-align: left;
    }
    .sidebar-btn:hover { background: rgba(255,255,255,0.05); color: var(--text); }
    .sidebar-btn.active {
      background: var(--accent-soft); color: var(--text); border-color: var(--border-strong);
    }
    .viewport { flex: 1; position: relative; background: var(--bg-deep); min-width: 0; }
    .tab-view { position: absolute; inset: 0; display: none; flex-direction: column; }
    .tab-view.active { display: flex; }
    .tab-view iframe.browser-frame { width: 100%; height: 100%; border: none; background: #fff; }
    .hub-screen {
      flex: 1; overflow-y: auto;
      background:
        radial-gradient(ellipse 75% 45% at 50% 0%, rgba(56, 189, 248, 0.16), transparent 65%),
        radial-gradient(ellipse 50% 35% at 85% 15%, rgba(52, 211, 153, 0.09), transparent 60%),
        var(--bg-deep);
      display: flex; flex-direction: column; align-items: center; padding: 30px 22px 52px;
    }
    .hub-box { width: 100%; max-width: 980px; }
    .settings-box { width: 100%; max-width: 720px; display: flex; flex-direction: column; gap: 16px; }
    .settings-card {
      background: var(--bg-panel); border: 1px solid var(--border); border-radius: 14px; padding: 18px 20px;
      display: flex; flex-direction: column; gap: 12px;
    }
    .settings-card h3 { font-size: 15px; font-weight: 700; color: var(--text); }
    .settings-card p { font-size: 13px; color: var(--muted); line-height: 1.45; }
    .settings-row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    .settings-card select {
      background: #060a14; border: 1px solid var(--border); color: var(--text);
      border-radius: 9px; padding: 8px 12px; font-size: 13px; outline: none;
    }
    .settings-status { font-size: 12px; color: var(--mint); min-height: 16px; }
    .ntp-box { max-width: 660px; margin: 22px auto 0; text-align: center; }
    .ntp-box h1 {
      font-size: 42px; font-weight: 850; letter-spacing: -1.2px;
      background: linear-gradient(135deg, #ffffff 20%, #38bdf8 65%, #34d399 100%);
      -webkit-background-clip: text; -webkit-text-fill-color: transparent; margin-bottom: 10px;
    }
    .ntp-box p { color: var(--muted); font-size: 14px; line-height: 1.5; margin-bottom: 24px; }
    .ntp-search {
      display: flex; background: var(--bg-panel); backdrop-filter: blur(12px);
      border: 1px solid var(--border); border-radius: 15px; padding: 6px 6px 6px 16px;
      margin-bottom: 28px; box-shadow: 0 16px 36px rgba(0, 0, 0, 0.45);
    }
    .ntp-search:focus-within { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.14); }
    .ntp-search input { flex: 1; background: transparent; border: none; color: #fff; font-size: 15px; outline: none; }
    .ntp-search button {
      background: linear-gradient(135deg, #38bdf8, #0ea5e9); color: #04101f; border: none;
      border-radius: 10px; padding: 10px 22px; font-weight: 700; font-size: 13px; cursor: pointer;
    }
    .ntp-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; }
    .ntp-card {
      background: var(--bg-panel); border: 1px solid var(--border); border-radius: 13px; padding: 15px 10px;
      cursor: pointer; display: flex; flex-direction: column; align-items: center; gap: 7px;
    }
    .ntp-card:hover { border-color: var(--border-strong); transform: translateY(-2px); background: var(--bg-elevated); }
    .ntp-icon {
      width: 36px; height: 36px; border-radius: 10px; background: var(--accent-soft);
      color: var(--accent); display: flex; align-items: center; justify-content: center; font-weight: 800; font-size: 14px;
    }
    .ntp-card span { font-size: 13px; font-weight: 600; color: var(--text); }
    .ntp-card small { font-size: 11px; color: var(--muted); }
    .games-header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: 12px; margin-bottom: 18px; }
    .games-header h2 { font-size: 25px; font-weight: 800; letter-spacing: -0.5px; }
    .games-sub { color: var(--muted); font-size: 13px; margin-top: 3px; }
    .games-count { font-size: 12px; color: var(--mint); font-weight: 600; }
    .games-controls { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 20px; align-items: center; }
    .games-controls input, .games-controls select {
      background: var(--bg-panel); border: 1px solid var(--border); color: var(--text);
      border-radius: 10px; padding: 9px 13px; font-size: 13px; outline: none;
    }
    .games-controls input:focus, .games-controls select:focus { border-color: var(--accent); }
    .games-controls input { flex: 1; min-width: 220px; }
    .games-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 14px; }
    .game-card {
      background: var(--bg-panel); border: 1px solid var(--border); border-radius: 14px; overflow: hidden;
      display: flex; flex-direction: column; justify-content: space-between; gap: 10px;
    }
    .game-card:hover { border-color: var(--border-strong); transform: translateY(-2px); }
    .game-art {
      width: 100%; height: 124px; background: #0b1326; border-bottom: 1px solid var(--border);
      display: flex; align-items: center; justify-content: center; overflow: hidden; position: relative;
    }
    .game-art img { width: 100%; height: 100%; object-fit: cover; display: block; }
    .game-art-fallback { font-size: 24px; font-weight: 800; color: var(--accent); letter-spacing: -0.5px; }
    .game-body { padding: 0 14px 14px; display: flex; flex-direction: column; gap: 10px; flex: 1; justify-content: space-between; }
    .game-title { font-size: 14px; font-weight: 700; color: var(--text); margin-bottom: 6px; word-break: break-word; }
    .game-meta { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 11px; color: var(--muted); }
    .game-tag { background: var(--accent-soft); color: var(--accent); padding: 2px 8px; border-radius: 999px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 120px; }
    .play-btn {
      background: linear-gradient(135deg, #38bdf8, #0ea5e9); color: #04101f; border: none; border-radius: 9px;
      padding: 8px 12px; font-size: 12px; font-weight: 700; cursor: pointer; width: 100%;
    }
    .game-player-shell {
      flex: 1; display: flex; flex-direction: column; background: #04070f; height: 100%;
    }
    .game-player-bar {
      height: 44px; background: #0b1222; border-bottom: 1px solid var(--border);
      padding: 0 12px; display: flex; align-items: center; justify-content: space-between; gap: 10px;
    }
    .game-player-info {
      display: flex; align-items: center; gap: 10px; min-width: 0;
    }
    .game-player-title {
      font-size: 13px; font-weight: 700; color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    }
    .game-player-src {
      font-size: 11px; color: var(--mint); background: var(--mint-soft); padding: 2px 8px; border-radius: 999px; white-space: nowrap;
    }
    .game-player-actions {
      display: flex; align-items: center; gap: 6px;
    }
    .gp-btn {
      background: rgba(15, 23, 42, 0.95); border: 1px solid var(--border); color: var(--text);
      padding: 5px 10px; border-radius: 7px; font-size: 11px; font-weight: 600; cursor: pointer; text-decoration: none;
    }
    .gp-btn:hover { border-color: var(--border-strong); background: var(--accent-soft); }
    .game-player-stage {
      flex: 1; position: relative; background: #000;
    }
    .game-player-stage iframe {
      width: 100%; height: 100%; border: none; display: block; background: #000;
    }
  </style>
</head>
<body>
  <div class="tab-strip">
    <div class="window-dots"><div class="dot r"></div><div class="dot y"></div><div class="dot g"></div></div>
    <div id="tabsContainer" class="tabs-container"></div>
    <button class="new-tab-btn" type="button" onclick="createTab()" title="New Tab">+</button>
  </div>

  <div class="nav-bar">
    <button class="nav-btn" type="button" onclick="navBack()" title="Back">←</button>
    <button class="nav-btn" type="button" onclick="navForward()" title="Forward">→</button>
    <button class="nav-btn" type="button" onclick="navReload()" title="Reload">↻</button>
    <button class="nav-btn" type="button" onclick="navHome()" title="New Tab Home">⌂</button>
    <span class="proxy-pill">● NEON'S PROXY · GCM</span>
    <div class="omnibox">
      <span class="lock">🔒</span>
      <input id="omniboxInput" type="text" placeholder="Search DuckDuckGo, enter URL, or paste GitHub repo/file URL..." autocomplete="off" onkeydown="if(event.key==='Enter') navigateActiveTab(this.value);" />
    </div>
    <button class="pill-btn" type="button" onclick="openGamesHub()">Games Hub</button>
    <button id="cloakBtn" class="pill-btn" type="button" onclick="toggleCloak()">Cloak: Off</button>
  </div>

  <div id="bookmarksBar" class="bookmarks-bar"></div>

  <div class="workspace">
    <aside class="nebula-sidebar" aria-label="Neon's Proxy Navigation">
      <div class="sidebar-label">Neon's Proxy</div>
      <button id="sideProxyBtn" class="sidebar-btn active" type="button" onclick="openProxySection()">
        <span>🌐</span><span>Proxy</span>
      </button>
      <button id="sideGamesBtn" class="sidebar-btn" type="button" onclick="openGamesSection()">
        <span>🎮</span><span>Games</span>
      </button>
      <button id="sideSettingsBtn" class="sidebar-btn" type="button" onclick="openSettingsSection()">
        <span>⚙️</span><span>Settings</span>
      </button>
    </aside>

    <div id="viewport" class="viewport"></div>
  </div>

  <script>
    const PROXY_BASE = <?php echo json_encode($scriptPath); ?>;
    const PRESETS = <?php echo json_encode($presets); ?>;
    const DEFAULT_FAVICON = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Ctext y='.9em' font-size='90'%3E%F0%9F%8C%90%3C/text%3E%3C/svg%3E";
    const DRIVE_FAVICON = "https://ssl.gstatic.com/images/branding/product/1x/drive_2020q4_32dp.png";
    const CLOAK_PRESETS = {
      off:   { title: "Neon's Proxy",            icon: DEFAULT_FAVICON },
      drive: { title: 'My Drive - Google Drive', icon: DRIVE_FAVICON },
      docs:  { title: 'Untitled document - Google Docs', icon: "https://ssl.gstatic.com/docs/documents/images/kix-favicon7.ico" },
      sheet: { title: 'Untitled spreadsheet - Google Sheets', icon: "https://ssl.gstatic.com/docs/spreadsheets/favicon3.ico" }
    };

    let tabs = [];
    let activeTabId = null;
    let tabCounter = 0;
    let cachedGames = null;
    let currentCloakKey = 'off';

    async function getEncryptedProxyHref(rawTarget, isAsset = false) {
      const qs = '?action=seal_url&target=' + encodeURIComponent(rawTarget) + (isAsset ? '&asset=1' : '');
      const res = await fetch(PROXY_BASE + qs);
      const data = await res.json();
      if (data && data.ok && data.url) return data.url;
      throw new Error('Failed to encrypt target URL');
    }

    function syncSidebarActive(mode) {
      const proxyActive = mode === 'proxy' || mode === 'ntp';
      const gamesActive = mode === 'games' || mode === 'game-player';
      const settingsActive = mode === 'settings';
      document.getElementById('sideProxyBtn').classList.toggle('active', proxyActive);
      document.getElementById('sideGamesBtn').classList.toggle('active', gamesActive);
      document.getElementById('sideSettingsBtn').classList.toggle('active', settingsActive);
    }

    function openProxySection() {
      if (!activeTabId) {
        createTab('', 'ntp');
        return;
      }
      const current = tabs.find(t => t.id === activeTabId);
      if (current && (current.mode === 'proxy' || current.mode === 'ntp')) {
        syncSidebarActive(current.mode);
        return;
      }
      renderNewTabPage(activeTabId);
    }

    function openGamesSection() {
      openGamesHub();
    }

    function openSettingsSection() {
      if (!activeTabId) {
        createTab('', 'settings');
        return;
      }
      renderSettingsPage(activeTabId);
    }

    function renderSettingsPage(id) {
      const tab = tabs.find(t => t.id === id);
      tab.mode = 'settings';
      tab.url = 'neon://settings';
      tab.title = 'Settings';
      document.getElementById('title_' + id).textContent = 'Settings';
      if (activeTabId === id) document.getElementById('omniboxInput').value = 'neon://settings';
      syncSidebarActive('settings');

      const view = document.getElementById('view_' + id);
      view.innerHTML = `
        <div class="hub-screen">
          <div class="settings-box">
            <div class="games-header">
              <div>
                <h2>Settings</h2>
                <p class="games-sub">Configure tab cloaking, quick reset, game catalog cache, and bookmarks.</p>
              </div>
            </div>

            <div class="settings-card">
              <h3>Tab Cloak</h3>
              <p>Disguise the browser tab title and icon while keeping your active session running.</p>
              <div class="settings-row">
                <select id="cloakPresetSelect">
                  <option value="off">Off (Neon's Proxy)</option>
                  <option value="drive">Google Drive</option>
                  <option value="docs">Google Docs</option>
                  <option value="sheet">Google Sheets</option>
                </select>
                <button id="applyCloakBtn" class="pill-btn active" type="button">Apply Cloak</button>
                <button id="panicResetBtn" class="pill-btn" type="button">Quick Reset / Home</button>
              </div>
              <div id="cloakStatus" class="settings-status"></div>
            </div>

            <div class="settings-card">
              <h3>Games Catalog Cache</h3>
              <p>Clear in-memory games and request a fresh catalog build from the PHP backend.</p>
              <div class="settings-row">
                <button id="clearCatalogBtn" class="pill-btn" type="button">Clear &amp; Refresh Catalog</button>
              </div>
              <div id="catalogStatus" class="settings-status"></div>
            </div>

            <div class="settings-card">
              <h3>Custom Bookmarks</h3>
              <p>Remove custom bookmarks saved in this browser's local storage.</p>
              <div class="settings-row">
                <button id="clearBookmarksBtn" class="pill-btn" type="button">Clear Custom Bookmarks</button>
              </div>
              <div id="bookmarksStatus" class="settings-status"></div>
            </div>
          </div>
        </div>
      `;

      const selectEl = document.getElementById('cloakPresetSelect');
      selectEl.value = currentCloakKey;

      document.getElementById('applyCloakBtn').addEventListener('click', () => {
        applyCloakPreset(selectEl.value);
        document.getElementById('cloakStatus').textContent = 'Cloak set to: ' + document.title;
      });

      document.getElementById('panicResetBtn').addEventListener('click', () => {
        applyCloakPreset('off');
        renderNewTabPage(id);
      });

      document.getElementById('clearCatalogBtn').addEventListener('click', async () => {
        cachedGames = null;
        document.getElementById('catalogStatus').textContent = 'Refreshing catalog...';
        try {
          const res = await fetch(PROXY_BASE + '?action=games_catalog&refresh=1');
          const data = await res.json();
          cachedGames = Array.isArray(data.games) ? data.games : [];
          document.getElementById('catalogStatus').textContent = 'Catalog refreshed (' + cachedGames.length + ' items loaded).';
        } catch (e) {
          document.getElementById('catalogStatus').textContent = 'Catalog refresh failed.';
        }
      });

      document.getElementById('clearBookmarksBtn').addEventListener('click', () => {
        localStorage.removeItem('nebula_bm_gh_v2');
        renderBookmarksBar();
        document.getElementById('bookmarksStatus').textContent = 'Custom bookmarks cleared.';
      });
    }

    function toDirectGameUrl(rawUrl) {
      let u = (rawUrl || '').trim();
      let m = u.match(/^https?:\/\/raw\.githubusercontent\.com\/([^/]+)\/([^/]+)\/([^/]+)\/(.+)$/i);
      if (m) return `https://cdn.jsdelivr.net/gh/${m[1]}/${m[2]}@${m[3]}/${m[4]}`;
      m = u.match(/^https?:\/\/github\.com\/([^/]+)\/([^/]+)\/(?:blob|raw)\/([^/]+)\/(.+)$/i);
      if (m) return `https://cdn.jsdelivr.net/gh/${m[1]}/${m[2]}@${m[3]}/${m[4]}`;
      m = u.match(/^https?:\/\/github\.com\/([^/]+)\/([^/]+)\/tree\/([^/]+)(?:\/(.*))?$/i);
      if (m) {
        const sub = m[4] ? '/' + m[4].replace(/^\/+/, '') : '/';
        return `https://cdn.jsdelivr.net/gh/${m[1]}/${m[2]}@${m[3]}${sub}`;
      }
      return u;
    }

    function injectBaseHrefForGame(html, targetUrl) {
      if (!targetUrl || /<base\s/i.test(html)) return html;
      const dirUrl = targetUrl.replace(/[^/]*$/, '');
      const tag = `<base href="${dirUrl.replace(/"/g, '&quot;')}">`;
      if (/<head[^>]*>/i.test(html)) {
        return html.replace(/<head([^>]*)>/i, `<head$1>${tag}`);
      }
      return tag + html;
    }

    function createTab(initialUrl = '', mode = 'ntp') {
      const id = 'tab_' + (++tabCounter);
      const initialTitle = mode === 'games' ? 'Games Hub' : (mode === 'settings' ? 'Settings' : 'New Tab');
      tabs.push({ id, title: initialTitle, url: initialUrl, mode });

      const tabEl = document.createElement('div');
      tabEl.className = 'tab';
      tabEl.id = 'btn_' + id;
      tabEl.onclick = () => switchTab(id);

      const titleSpan = document.createElement('span');
      titleSpan.className = 'tab-title';
      titleSpan.id = 'title_' + id;
      titleSpan.textContent = initialTitle;

      const closeBtn = document.createElement('button');
      closeBtn.className = 'tab-close';
      closeBtn.type = 'button';
      closeBtn.textContent = '✕';
      closeBtn.onclick = (ev) => { ev.stopPropagation(); closeTab(id); };

      tabEl.append(titleSpan, closeBtn);
      document.getElementById('tabsContainer').appendChild(tabEl);

      const viewEl = document.createElement('div');
      viewEl.className = 'tab-view';
      viewEl.id = 'view_' + id;
      document.getElementById('viewport').appendChild(viewEl);

      switchTab(id);
      if (mode === 'games') renderGamesHub(id);
      else if (mode === 'settings') renderSettingsPage(id);
      else if (initialUrl) loadUrlInTab(id, initialUrl);
      else renderNewTabPage(id);
    }

    function switchTab(id) {
      activeTabId = id;
      tabs.forEach(t => {
        document.getElementById('btn_' + t.id).classList.toggle('active', t.id === id);
        document.getElementById('view_' + t.id).classList.toggle('active', t.id === id);
      });
      const current = tabs.find(t => t.id === id);
      document.getElementById('omniboxInput').value = current ? current.url : '';
      if (current) syncSidebarActive(current.mode);
    }

    function closeTab(id) {
      if (tabs.length === 1) { navHome(); return; }
      const idx = tabs.findIndex(t => t.id === id);
      tabs.splice(idx, 1);
      document.getElementById('btn_' + id).remove();
      document.getElementById('view_' + id).remove();
      if (activeTabId === id) switchTab(tabs[Math.max(0, idx - 1)].id);
    }

    function renderNewTabPage(id) {
      const tab = tabs.find(t => t.id === id);
      tab.url = '';
      tab.mode = 'ntp';
      tab.title = 'New Tab';
      document.getElementById('title_' + id).textContent = 'New Tab';
      if (activeTabId === id) document.getElementById('omniboxInput').value = '';
      syncSidebarActive('ntp');

      const cardsHtml = PRESETS.map(p => `
        <div class="ntp-card" data-url="${p.url.replace(/"/g, '&quot;')}">
          <div class="ntp-icon">${p.icon}</div>
          <span>${p.name}</span>
          <small>${p.sub}</small>
        </div>
      `).join('');

      const view = document.getElementById('view_' + id);
      view.innerHTML = `
        <div class="hub-screen">
          <div class="ntp-box">
            <h1>Neon's Proxy</h1>
            <p>Browse the web via encrypted PHP relay and launch games from GUG, GN-Math, and GitHub repositories.</p>
            <div class="ntp-search">
              <input type="text" placeholder="Search DuckDuckGo, enter URL, or GitHub repo link..." />
              <button type="button">Go</button>
            </div>
            <div class="ntp-grid">${cardsHtml}</div>
          </div>
        </div>
      `;

      const searchInput = view.querySelector('.ntp-search input');
      const goBtn = view.querySelector('.ntp-search button');
      searchInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') navigateActiveTab(searchInput.value);
      });
      goBtn.addEventListener('click', () => navigateActiveTab(searchInput.value));
      view.querySelectorAll('.ntp-card').forEach(card => {
        card.addEventListener('click', () => navigateActiveTab(card.dataset.url));
      });
    }

    function openGamesHub() {
      if (!activeTabId) createTab('', 'games');
      else renderGamesHub(activeTabId);
    }

    async function launchDirectGame(tabId, gameObj) {
      const directUrl = toDirectGameUrl(gameObj.url || '');
      if (!directUrl) return;

      const tab = tabs.find(t => t.id === tabId);
      if (tab) {
        tab.mode = 'game-player';
        tab.url = directUrl;
        tab.title = gameObj.title || 'Game';
        document.getElementById('title_' + tabId).textContent = tab.title;
        if (activeTabId === tabId) document.getElementById('omniboxInput').value = directUrl;
      }
      syncSidebarActive('game-player');

      const view = document.getElementById('view_' + tabId);
      view.innerHTML = '';

      const shell = document.createElement('div');
      shell.className = 'game-player-shell';

      const bar = document.createElement('div');
      bar.className = 'game-player-bar';

      const info = document.createElement('div');
      info.className = 'game-player-info';

      const titleEl = document.createElement('span');
      titleEl.className = 'game-player-title';
      titleEl.textContent = gameObj.title || 'Game';

      const srcEl = document.createElement('span');
      srcEl.className = 'game-player-src';
      srcEl.textContent = gameObj.source || 'Direct';

      info.append(titleEl, srcEl);

      const actions = document.createElement('div');
      actions.className = 'game-player-actions';

      const backBtn = document.createElement('button');
      backBtn.className = 'gp-btn';
      backBtn.type = 'button';
      backBtn.textContent = '← Games Hub';
      backBtn.onclick = () => renderGamesHub(tabId);

      const fsBtn = document.createElement('button');
      fsBtn.className = 'gp-btn';
      fsBtn.type = 'button';
      fsBtn.textContent = 'Fullscreen';

      const extLink = document.createElement('a');
      extLink.className = 'gp-btn';
      extLink.href = directUrl;
      extLink.target = '_blank';
      extLink.rel = 'noopener noreferrer';
      extLink.textContent = 'Direct Link ↗';

      actions.append(backBtn, fsBtn, extLink);
      bar.append(info, actions);

      const stage = document.createElement('div');
      stage.className = 'game-player-stage';

      const iframe = document.createElement('iframe');
      iframe.id = 'game_frame_' + tabId;
      iframe.setAttribute('allowfullscreen', 'true');
      iframe.setAttribute('allow', 'fullscreen; autoplay; gamepad; pointer-lock');

      fsBtn.onclick = () => {
        const target = stage.requestFullscreen ? stage : iframe;
        if (target.requestFullscreen) {
          target.requestFullscreen().catch(() => {});
        }
      };

      stage.appendChild(iframe);
      shell.append(bar, stage);
      view.appendChild(shell);

      try {
        const res = await fetch(directUrl);
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const text = await res.text();
        if (/^\s*<!DOCTYPE\s+html|<html\b/i.test(text) || directUrl.toLowerCase().endsWith('.html')) {
          iframe.srcdoc = injectBaseHrefForGame(text, directUrl);
        } else {
          iframe.src = directUrl;
        }
      } catch (_) {
        iframe.src = directUrl;
      }
    }

    async function renderGamesHub(id, forceRefresh = false) {
      const tab = tabs.find(t => t.id === id);
      tab.mode = 'games';
      tab.url = 'neon://games';
      tab.title = 'Games Hub';
      document.getElementById('title_' + id).textContent = 'Games Hub';
      if (activeTabId === id) document.getElementById('omniboxInput').value = 'neon://games';
      syncSidebarActive('games');

      const view = document.getElementById('view_' + id);
      view.innerHTML = `
        <div class="hub-screen">
          <div class="hub-box">
            <div class="games-header">
              <div>
                <h2>Games Hub</h2>
                <p class="games-sub">GUG library (game.json &amp; apps.json), GN-Math zones, and GitHub repositories.</p>
              </div>
              <div id="gamesCount_${id}" class="games-count"></div>
            </div>
            <div class="games-controls">
              <input id="gameSearch_${id}" type="text" placeholder="Search games by title or library..." />
              <select id="gameSource_${id}">
                <option value="ALL">All Libraries</option>
                <option value="GUG Games">GUG Games</option>
                <option value="GUG Apps">GUG Apps</option>
                <option value="UGS GitHub">UGS GitHub</option>
                <option value="GN-Math GitHub">GN-Math GitHub</option>
              </select>
              <button id="refreshCatalog_${id}" class="pill-btn" type="button">Refresh Catalog</button>
            </div>
            <div id="gamesGrid_${id}" class="games-grid"><p class="games-sub">Loading GUG library, GN-Math, and GitHub games...</p></div>
          </div>
        </div>
      `;

      const refreshBtn = document.getElementById('refreshCatalog_' + id);
      refreshBtn.addEventListener('click', () => {
        cachedGames = null;
        renderGamesHub(id, true);
      });

      if (!cachedGames || forceRefresh) {
        try {
          const qs = forceRefresh ? '?action=games_catalog&refresh=1' : '?action=games_catalog';
          const res = await fetch(PROXY_BASE + qs);
          const data = await res.json();
          cachedGames = Array.isArray(data.games) ? data.games : [];
        } catch (e) {
          cachedGames = [];
        }
      }

      const searchEl = document.getElementById('gameSearch_' + id);
      const sourceEl = document.getElementById('gameSource_' + id);
      const gridEl = document.getElementById('gamesGrid_' + id);
      const countEl = document.getElementById('gamesCount_' + id);

      function drawGames() {
        const q = (searchEl.value || '').trim().toLowerCase();
        const src = sourceEl.value;
        const filtered = cachedGames.filter(g => {
          const matchSrc = src === 'ALL' || g.source === src;
          const matchQ = !q || (g.title || '').toLowerCase().includes(q) || (g.genre || '').toLowerCase().includes(q) || (g.source || '').toLowerCase().includes(q);
          return matchSrc && matchQ;
        });

        countEl.textContent = filtered.length + ' / ' + cachedGames.length + ' games shown';

        if (filtered.length === 0) {
          gridEl.innerHTML = '<p class="games-sub">No matching games found.</p>';
          return;
        }

        gridEl.innerHTML = '';
        filtered.forEach(g => {
          const card = document.createElement('div');
          card.className = 'game-card';

          const art = document.createElement('div');
          art.className = 'game-art';

          const fallbackLabel = document.createElement('div');
          fallbackLabel.className = 'game-art-fallback';
          fallbackLabel.textContent = (g.title || 'GAME').slice(0, 2).toUpperCase();
          art.appendChild(fallbackLabel);

          if (g.card) {
            const img = document.createElement('img');
            img.src = g.card;
            img.alt = g.title || 'Game cover';
            img.loading = 'lazy';
            img.onload = () => { fallbackLabel.style.display = 'none'; };
            img.onerror = () => { img.remove(); fallbackLabel.style.display = 'flex'; };
            art.appendChild(img);
          }

          const body = document.createElement('div');
          body.className = 'game-body';
          body.innerHTML = `
            <div>
              <div class="game-title"></div>
              <div class="game-meta">
                <span>${g.source || 'GUG'}</span>
                <span class="game-tag">${g.genre || 'GUG Game'}</span>
              </div>
            </div>
            <button class="play-btn" type="button">Play Game</button>
          `;
          body.querySelector('.game-title').textContent = g.title;
          body.querySelector('.play-btn').addEventListener('click', () => launchDirectGame(id, g));

          card.append(art, body);
          gridEl.appendChild(card);
        });
      }

      searchEl.addEventListener('input', drawGames);
      sourceEl.addEventListener('change', drawGames);
      drawGames();
    }

    async function loadUrlInTab(id, rawInput) {
      const clean = rawInput.trim();
      if (!clean) return;
      if (clean.toLowerCase() === 'neon://games' || clean.toLowerCase() === 'nebula://games') {
        renderGamesHub(id);
        return;
      }
      if (clean.toLowerCase() === 'neon://settings' || clean.toLowerCase() === 'nebula://settings') {
        renderSettingsPage(id);
        return;
      }
      const tab = tabs.find(t => t.id === id);
      tab.mode = 'proxy';
      tab.url = clean;
      tab.title = clean.replace(/^https?:\/\//i, '').split('/')[0] || 'Encrypting...';
      document.getElementById('title_' + id).textContent = tab.title;
      if (activeTabId === id) document.getElementById('omniboxInput').value = clean;
      syncSidebarActive('proxy');

      const view = document.getElementById('view_' + id);
      view.innerHTML = '';
      const iframe = document.createElement('iframe');
      iframe.className = 'browser-frame';
      iframe.id = 'frame_' + id;
      view.appendChild(iframe);

      try {
        iframe.src = await getEncryptedProxyHref(clean, false);
      } catch (_) {
        iframe.src = 'about:blank';
      }
    }

    function navigateActiveTab(rawInput) {
      if (!activeTabId) createTab(rawInput, 'proxy');
      else loadUrlInTab(activeTabId, rawInput);
    }

    function navHome() { if (activeTabId) renderNewTabPage(activeTabId); }
    function navBack() {
      const tab = tabs.find(t => t.id === activeTabId);
      if (tab && (tab.mode === 'game-player' || tab.mode === 'settings')) { renderGamesHub(activeTabId); return; }
      const f = document.getElementById('frame_' + activeTabId);
      try { f.contentWindow.history.back(); } catch (e) {}
    }
    function navForward() {
      const f = document.getElementById('frame_' + activeTabId);
      try { f.contentWindow.history.forward(); } catch (e) {}
    }
    function navReload() {
      const gf = document.getElementById('game_frame_' + activeTabId);
      if (gf) { gf.src = gf.src; return; }
      const f = document.getElementById('frame_' + activeTabId);
      if (f) f.src = f.src;
    }

    window.addEventListener('message', (event) => {
      if (event.data && event.data.type === 'NEBULA_NAV') {
        const current = tabs.find(t => t.id === activeTabId);
        if (current && current.mode === 'proxy') {
          current.url = event.data.url || current.url;
          current.title = event.data.title || current.url.replace(/^https?:\/\//i, '').split('/')[0] || 'Tab';
          document.getElementById('title_' + current.id).textContent = current.title;
          document.getElementById('omniboxInput').value = current.url;
        }
      }
    });

    function getBookmarks() {
      try { return JSON.parse(localStorage.getItem('nebula_bm_gh_v2') || '[]'); } catch (e) { return []; }
    }

    function renderBookmarksBar() {
      const bar = document.getElementById('bookmarksBar');
      bar.innerHTML = '';
      const saved = getBookmarks();
      const all = [...PRESETS, ...saved];

      all.forEach((b, i) => {
        const btn = document.createElement('button');
        btn.className = 'bm-item';
        btn.type = 'button';
        btn.innerHTML = `<span>🌐</span> ${b.name}`;
        btn.addEventListener('click', () => navigateActiveTab(b.url));
        if (i >= PRESETS.length) {
          btn.addEventListener('contextmenu', (e) => {
            e.preventDefault();
            removeBookmark(i - PRESETS.length);
          });
        }
        bar.appendChild(btn);
      });

      const addBtn = document.createElement('button');
      addBtn.className = 'bm-item bm-add';
      addBtn.type = 'button';
      addBtn.textContent = '+ Bookmark';
      addBtn.addEventListener('click', addBookmark);
      bar.appendChild(addBtn);
    }

    function addBookmark() {
      const current = tabs.find(t => t.id === activeTabId);
      const name = prompt('Bookmark Name:');
      if (!name) return;
      let url = prompt('Website URL:', current && current.url ? current.url : '');
      if (!url) return;
      url = url.trim();
      if (!/^https?:\/\//i.test(url) && url.includes('.')) url = 'https://' + url;
      const list = getBookmarks();
      list.push({ name: name.trim(), url });
      localStorage.setItem('nebula_bm_gh_v2', JSON.stringify(list));
      renderBookmarksBar();
    }

    function removeBookmark(idx) {
      if (!confirm('Remove this bookmark?')) return;
      const list = getBookmarks();
      list.splice(idx, 1);
      localStorage.setItem('nebula_bm_gh_v2', JSON.stringify(list));
      renderBookmarksBar();
    }

    function applyCloakPreset(key) {
      const preset = CLOAK_PRESETS[key] || CLOAK_PRESETS.off;
      currentCloakKey = CLOAK_PRESETS[key] ? key : 'off';
      const btn = document.getElementById('cloakBtn');
      const fav = document.getElementById('favicon');
      document.title = preset.title;
      fav.href = preset.icon;
      const isOn = currentCloakKey !== 'off';
      btn.textContent = isOn ? 'Cloak: On' : 'Cloak: Off';
      btn.classList.toggle('active', isOn);
    }

    function toggleCloak() {
      applyCloakPreset(currentCloakKey === 'off' ? 'drive' : 'off');
    }

    renderBookmarksBar();
    createTab();
  </script>
</body>
</html>
<?php
    exit;
}

$rawInput = toJsDelivrUrl(trim((string) $targetParam));
$isAsset  = isset($_GET['asset']) && $_GET['asset'] === '1';

$candidates = [];
if (!$isAsset && !preg_match('#^https?://#i', $rawInput) && (str_contains($rawInput, ' ') || !str_contains($rawInput, '.'))) {
    $q = http_build_query(['q' => $rawInput]);
    $candidates[] = 'https://lite.duckduckgo.com/lite/?' . $q;
    $candidates[] = 'https://html.duckduckgo.com/html/?' . $q;
} else {
    $cleanUrl = preg_replace('#^(https?):/+#i', '$1://', $rawInput);
    if (!preg_match('#^https?://#i', $cleanUrl)) {
        $cleanUrl = 'https://' . ltrim($cleanUrl, '/');
    }
    $cleanUrl = toJsDelivrUrl($cleanUrl);
    $candidates[] = $cleanUrl;

    if (!$isAsset) {
        $p = parse_url($cleanUrl);
        if ($p && !empty($p['host'])) {
            $h = $p['host'];
            $rest = ($p['path'] ?? '') . (isset($p['query']) ? '?' . $p['query'] : '');
            if (!str_starts_with($h, 'www.') && $h !== 'cdn.jsdelivr.net') {
                $candidates[] = 'https://www.' . $h . $rest;
            }
            $candidates[] = 'http://' . $h . $rest;
        }
    }
}

$candidates = array_values(array_filter(array_unique(array_map('toJsDelivrUrl', $candidates)), 'isSafeTargetUrl'));

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
$reqContentType = $_SERVER['CONTENT_TYPE'] ?? '';
$rawInputBody = ($method === 'POST') ? (file_get_contents('php://input') ?: '') : '';
if ($method === 'POST' && $rawInputBody === '' && !empty($_POST)) {
    $rawInputBody = http_build_query($_POST);
    if ($reqContentType === '') {
        $reqContentType = 'application/x-www-form-urlencoded';
    }
}

$result = null;
$lastError = 'Target blocked or unreachable';

foreach ($candidates as $tryUrl) {
    $hasCookies = getOriginCookieHeader($tryUrl) !== '';
    $canUseCache = ($method === 'GET') && ($isAsset || !$hasCookies);

    if ($canUseCache) {
        $cached = readCache($tryUrl, $isAsset, false);
        if ($cached !== null) {
            $result = $cached;
            break;
        }
    }

    $attempt = attemptFetch($tryUrl, $method, $rawInputBody, $reqContentType);
    if ($attempt['ok']) {
        $attempt['fromCache'] = false;
        $attempt['expiresAt'] = time() + ($isAsset ? NEBULA_ASSET_TTL : NEBULA_PAGE_TTL);
        if ($canUseCache) {
            writeCache($tryUrl, $isAsset, $attempt);
        }
        $result = $attempt;
        break;
    }

    if ($canUseCache) {
        $stale = readCache($tryUrl, $isAsset, true);
        if ($stale !== null) {
            $result = $stale;
            break;
        }
    }
    $lastError = $attempt['error'];
}

if (!$result) {
    http_response_code(502);
    if (!$isAsset) {
        $triedList = implode(', ', array_map(fn($u) => htmlspecialchars($u, ENT_QUOTES, 'UTF-8'), $candidates));
        echo "<div style='font-family:-apple-system,sans-serif;background:#060913;color:#f8fafc;height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:24px;'>
                <h2 style='color:#fb7185;margin-bottom:8px;'>Proxy Fetch Failed</h2>
                <p style='color:#94a3b8;margin-bottom:12px;max-width:560px;'>Tried: <code>{$triedList}</code></p>
                <p style='color:#64748b;font-size:13px;max-width:560px;'>Reason: " . htmlspecialchars($lastError, ENT_QUOTES, 'UTF-8') . "</p>
              </div>";
    }
    exit;
}

$targetUrl   = $result['finalUrl'];
$body        = $result['body'];
$contentType = $result['contentType'];
$expiresAt   = (int) ($result['expiresAt'] ?? (time() + ($isAsset ? NEBULA_ASSET_TTL : NEBULA_PAGE_TTL)));

$parsed = parse_url($targetUrl);
$scheme = $parsed['scheme'] ?? 'https';
$host   = $parsed['host'] ?? '';
$port   = isset($parsed['port']) ? ':' . $parsed['port'] : '';
$origin = $scheme . '://' . $host . $port;
$path   = $parsed['path'] ?? '/';
$dir    = rtrim(str_replace('\\', '/', dirname($path)), '/');

$cleanTargetPath = strtolower((string) parse_url($targetUrl, PHP_URL_PATH));
if (
    str_ends_with($cleanTargetPath, '.html') ||
    str_ends_with($cleanTargetPath, '.htm') ||
    (preg_match('/^\s*<!DOCTYPE\s+html|<html\b/i', $body) === 1 && stripos($contentType, 'json') === false)
) {
    $contentType = 'text/html; charset=utf-8';
}

function resolveUrl(string $rel, string $origin, string $dir, string $path): string {
    $rel = trim($rel);
    if ($rel === '' || str_starts_with($rel, '#') || preg_match('#^(data|blob|javascript|mailto|tel):#i', $rel)) {
        return $rel;
    }
    if (preg_match('#^https?://#i', $rel)) {
        return toJsDelivrUrl($rel);
    }
    if (str_starts_with($rel, '//')) {
        return toJsDelivrUrl('https:' . $rel);
    }
    if (str_starts_with($rel, '?')) {
        return $origin . $path . $rel;
    }
    if (str_starts_with($rel, '/')) {
        return $origin . $rel;
    }
    return $origin . ($dir === '' ? '/' : $dir . '/') . $rel;
}

function proxyAssetUrl(string $absUrl, string $safeScriptPath): string {
    if ($absUrl === '' || str_starts_with($absUrl, '#') || preg_match('#^(data|blob|javascript|mailto|tel):#i', $absUrl)) {
        return $absUrl;
    }
    return buildEncryptedProxyLink($safeScriptPath, toJsDelivrUrl($absUrl), true);
}

function rewriteCssUrls(string $css, string $origin, string $dir, string $path, string $safeScriptPath): string {
    $css = preg_replace_callback('#@import\s+(?:url\(\s*)?(["\']?)([^"\'\)\s]+)\1\s*\)?#i', function ($m) use ($origin, $dir, $path, $safeScriptPath) {
        $abs = resolveUrl(html_entity_decode($m[2], ENT_QUOTES), $origin, $dir, $path);
        return '@import url("' . proxyAssetUrl($abs, $safeScriptPath) . '")';
    }, $css);

    $css = preg_replace_callback('#url\(\s*(["\']?)([^"\'\)]+)\1\s*\)#i', function ($m) use ($origin, $dir, $path, $safeScriptPath) {
        $raw = trim($m[2]);
        if ($raw === '' || preg_match('#^(data|blob):#i', $raw) || str_starts_with($raw, '#')) {
            return $m[0];
        }
        $abs = resolveUrl(html_entity_decode($raw, ENT_QUOTES), $origin, $dir, $path);
        return 'url("' . proxyAssetUrl($abs, $safeScriptPath) . '")';
    }, $css);

    return $css;
}

header("Content-Type: " . $contentType);
header("X-Content-Type-Options: nosniff");
header('X-Nebula-Cache: ' . (!empty($result['stale']) ? 'STALE' : (!empty($result['fromCache']) ? 'HIT' : 'MISS')));

if (stripos($contentType, 'text/css') !== false) {
    $body = rewriteCssUrls($body, $origin, $dir, $path, $safeScriptPath);
    if ($method === 'GET') {
        maybeSendNotModified($body, $expiresAt, $isAsset);
    }
    echo $body;
    exit;
}

if (stripos($contentType, 'text/html') !== false) {
    $gameBaseHref = htmlspecialchars($origin . ($dir === '' ? '/' : $dir . '/'), ENT_QUOTES, 'UTF-8');
    $body = preg_replace('#<base\b[^>]*>#i', '', $body);
    $body = '<base href="' . $gameBaseHref . '">' . $body;
    $body = preg_replace('#<meta[^>]+http-equiv=["\']Content-Security-Policy["\'][^>]*>#i', '', $body);

    $body = preg_replace_callback('#(<a\b[^>]*?\bhref=)(["\'])([^"\']*)\2#i', function ($m) use ($origin, $dir, $path, $scriptPath) {
        $raw = html_entity_decode($m[3], ENT_QUOTES);
        if ($raw === '' || str_starts_with($raw, '#') || preg_match('#^(javascript|mailto|tel):#i', $raw)) {
            return $m[0];
        }
        $abs = resolveUrl($raw, $origin, $dir, $path);
        $proxied = buildEncryptedProxyLink($scriptPath, $abs, false);
        return $m[1] . $m[2] . htmlspecialchars($proxied, ENT_QUOTES, 'UTF-8') . $m[2];
    }, $body);

    $body = preg_replace('#(<a\b[^>]*?)\btarget=(["\'])_blank\2#i', '$1', $body);

    $body = preg_replace_callback('#(<(?:img|script|link|source|video|audio|iframe|embed)\b[^>]*?\b(?:src|href)=)(["\'])([^"\']*)\2#i', function ($m) use ($origin, $dir, $path, $scriptPath, $safeScriptPath) {
        $raw = html_entity_decode($m[3], ENT_QUOTES);
        if ($raw === '' || preg_match('#^(data|blob|javascript):#i', $raw)) {
            return $m[0];
        }
        $abs = resolveUrl($raw, $origin, $dir, $path);
        $proxied = (stripos($m[1], '<iframe') === 0)
            ? buildEncryptedProxyLink($scriptPath, $abs, false)
            : proxyAssetUrl($abs, $safeScriptPath);
        return $m[1] . $m[2] . htmlspecialchars($proxied, ENT_QUOTES, 'UTF-8') . $m[2];
    }, $body);

    $body = preg_replace_callback('#(<img\b[^>]*?\b(?:data-src|data-original)=)(["\'])([^"\']*)\2#i', function ($m) use ($origin, $dir, $path, $safeScriptPath) {
        $raw = html_entity_decode($m[3], ENT_QUOTES);
        if ($raw === '' || preg_match('#^(data|blob|javascript):#i', $raw)) {
            return $m[0];
        }
        $abs = resolveUrl($raw, $origin, $dir, $path);
        $proxied = proxyAssetUrl($abs, $safeScriptPath);
        return $m[1] . $m[2] . htmlspecialchars($proxied, ENT_QUOTES, 'UTF-8') . $m[2];
    }, $body);

    $body = preg_replace_callback('#(\bsrcset=)(["\'])([^"\']*)\2#i', function ($m) use ($origin, $dir, $path, $safeScriptPath) {
        $parts = explode(',', $m[3]);
        $fixed = [];
        foreach ($parts as $part) {
            $trim = trim($part);
            if ($trim === '') continue;
            $tokens = preg_split('/\s+/', $trim, 2);
            $abs = resolveUrl(html_entity_decode($tokens[0], ENT_QUOTES), $origin, $dir, $path);
            $fixed[] = htmlspecialchars(proxyAssetUrl($abs, $safeScriptPath), ENT_QUOTES, 'UTF-8') . (isset($tokens[1]) ? ' ' . $tokens[1] : '');
        }
        return $m[1] . $m[2] . implode(', ', $fixed) . $m[2];
    }, $body);

    $body = preg_replace_callback('#(<style\b[^>]*>)(.*?)(</style>)#is', function ($m) use ($origin, $dir, $path, $safeScriptPath) {
        return $m[1] . rewriteCssUrls($m[2], $origin, $dir, $path, $safeScriptPath) . $m[3];
    }, $body);

    $body = preg_replace_callback('#(\bstyle=)(["\'])([^"\']*)\2#i', function ($m) use ($origin, $dir, $path, $safeScriptPath) {
        return $m[1] . $m[2] . rewriteCssUrls($m[3], $origin, $dir, $path, $safeScriptPath) . $m[2];
    }, $body);

    $defaultFormAction = htmlspecialchars(buildEncryptedProxyLink($scriptPath, $targetUrl, false), ENT_QUOTES, 'UTF-8');
    $body = preg_replace_callback('#<form\b([^>]*)>#i', function ($m) use ($origin, $dir, $path, $scriptPath, $targetUrl, $defaultFormAction) {
        $attrs = $m[1];
        if (preg_match('#\baction=(["\'])([^"\']*)\1#i', $attrs, $am)) {
            $raw = html_entity_decode($am[2], ENT_QUOTES);
            $abs = ($raw === '') ? $targetUrl : resolveUrl($raw, $origin, $dir, $path);
            $proxied = htmlspecialchars(buildEncryptedProxyLink($scriptPath, $abs, false), ENT_QUOTES, 'UTF-8');
            $attrs = preg_replace('#\baction=(["\'])([^"\']*)\1#i', 'action="' . $proxied . '"', $attrs, 1);
            return '<form' . $attrs . '>';
        }
        return '<form' . $attrs . ' action="' . $defaultFormAction . '">';
    }, $body);

    $jsTargetUrl = json_encode($targetUrl);
    $jsBaseProxy = json_encode($scriptPath);
    $headBridge = <<<HTML
<script>
  (function() {
    const baseProxy = {$jsBaseProxy};
    const currentProxyTarget = {$jsTargetUrl};

    function mapGithubToJsDelivr(raw) {
      if (typeof raw !== 'string') return raw;
      let m = raw.match(/^https?:\/\/raw\.githubusercontent\.com\/([^/]+)\/([^/]+)\/([^/]+)\/(.+)$/i);
      if (m) return `https://cdn.jsdelivr.net/gh/\${m[1]}/\${m[2]}@\${m[3]}/\${m[4]}`;
      m = raw.match(/^https?:\/\/github\.com\/([^/]+)\/([^/]+)\/(?:blob|raw)\/([^/]+)\/(.+)$/i);
      if (m) return `https://cdn.jsdelivr.net/gh/\${m[1]}/\${m[2]}@\${m[3]}/\${m[4]}`;
      return raw;
    }

    function toProxiedAsset(inputUrl) {
      try {
        if (!inputUrl || typeof inputUrl !== 'string') return inputUrl;
        if (inputUrl.startsWith(baseProxy) || inputUrl.startsWith('data:') || inputUrl.startsWith('blob:')) return inputUrl;
        const abs = mapGithubToJsDelivr(new URL(inputUrl, currentProxyTarget).toString());
        return baseProxy + '?asset=1&url=' + encodeURIComponent(abs);
      } catch (e) {
        return inputUrl;
      }
    }

    function toProxiedPageUrl(inputUrl) {
      try {
        if (!inputUrl || typeof inputUrl !== 'string') return null;
        const abs = mapGithubToJsDelivr(new URL(inputUrl, currentProxyTarget).toString());
        return baseProxy + '?url=' + encodeURIComponent(abs);
      } catch (e) {
        return null;
      }
    }

    function hookSrcSetter(proto) {
      if (!proto) return;
      const desc = Object.getOwnPropertyDescriptor(proto, 'src');
      if (desc && typeof desc.set === 'function') {
        Object.defineProperty(proto, 'src', {
          get: desc.get,
          set: function(val) { return desc.set.call(this, toProxiedAsset(val)); },
          configurable: true
        });
      }
    }
    hookSrcSetter(window.HTMLScriptElement && window.HTMLScriptElement.prototype);
    hookSrcSetter(window.HTMLImageElement && window.HTMLImageElement.prototype);

    if (window.HTMLLinkElement && window.HTMLLinkElement.prototype) {
      const linkDesc = Object.getOwnPropertyDescriptor(window.HTMLLinkElement.prototype, 'href');
      if (linkDesc && typeof linkDesc.set === 'function') {
        Object.defineProperty(window.HTMLLinkElement.prototype, 'href', {
          get: linkDesc.get,
          set: function(val) { return linkDesc.set.call(this, toProxiedAsset(val)); },
          configurable: true
        });
      }
    }

    const origOpenWindow = window.open;
    if (origOpenWindow) {
      window.open = function(url, target, features) {
        const mapped = typeof url === 'string' && url !== '' ? toProxiedPageUrl(url) : url;
        return origOpenWindow.call(this, mapped || url, target, features);
      };
    }

    const origPush = history.pushState;
    const origReplace = history.replaceState;
    if (origPush) {
      history.pushState = function(state, title, url) {
        const mapped = typeof url === 'string' ? toProxiedPageUrl(url) : url;
        return origPush.call(this, state, title, mapped || undefined);
      };
    }
    if (origReplace) {
      history.replaceState = function(state, title, url) {
        const mapped = typeof url === 'string' ? toProxiedPageUrl(url) : url;
        return origReplace.call(this, state, title, mapped || undefined);
      };
    }

    const origFetch = window.fetch;
    if (origFetch) {
      window.fetch = function(resource, init) {
        if (typeof resource === 'string') {
          resource = toProxiedAsset(resource);
        } else if (resource && resource.url) {
          resource = new Request(toProxiedAsset(resource.url), resource);
        }
        return origFetch.call(this, resource, init);
      };
    }

    const origOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(method, url) {
      if (typeof url === 'string') {
        arguments[1] = toProxiedAsset(url);
      }
      return origOpen.apply(this, arguments);
    };
  })();
</script>
HTML;

    if (stripos($body, '<head>') !== false) {
        $pos = stripos($body, '<head>');
        $body = substr_replace($body, '<head>' . $headBridge, $pos, 6);
    } else {
        $body = $headBridge . $body;
    }

    $footBridge = <<<HTML
<script>
  (function() {
    const baseProxy = {$jsBaseProxy};
    const currentProxyTarget = {$jsTargetUrl};

    function notifyParent() {
      if (window.parent && window.parent !== window) {
        window.parent.postMessage({
          type: 'NEBULA_NAV',
          url: currentProxyTarget,
          title: document.title || ''
        }, '*');
      }
    }

    window.addEventListener('DOMContentLoaded', notifyParent);
    window.addEventListener('popstate', notifyParent);

    document.addEventListener('submit', function(e) {
      const form = e.target;
      if (!form) return;
      if ((form.method || 'GET').toUpperCase() === 'GET') {
        e.preventDefault();
        const target = new URL(currentProxyTarget);
        const data = new FormData(form);
        for (const [k, v] of data.entries()) {
          target.searchParams.set(k, v);
        }
        window.location.href = baseProxy + '?url=' + encodeURIComponent(target.toString());
      }
    });
  })();
</script>
HTML;

    if (stripos($body, '</body>') !== false) {
        $pos = strripos($body, '</body>');
        $body = substr_replace($body, $footBridge . '</body>', $pos, 7);
    } else {
        $body .= $footBridge;
    }

    if (NEBULA_TRIM_HTML) {
        $body = trimHtmlBytes($body);
    }
}

if ($method === 'GET') {
    maybeSendNotModified($body, $expiresAt, $isAsset);
}

echo $body;
