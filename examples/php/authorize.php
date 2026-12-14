<?php
declare(strict_types=1);

use phpseclib3\Crypt\RSA;

require __DIR__ . '/vendor/autoload.php';

function requiredEnv(string $name): string
{
    return getenv($name) ?: throw new RuntimeException("Set $name");
}

function b64url(string $bytes): string
{
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
}

$issuer = rtrim(getenv('ID_API_URL') ?: 'https://id-api.verificahub.ru', '/');
$hosted = rtrim(getenv('ID_WEB_URL') ?: 'https://id.verificahub.ru', '/');
$id = requiredEnv('CLIENT_ID');
$secret = requiredEnv('CLIENT_SECRET');
$callback = rtrim(requiredEnv('BASE_URL'), '/') . '/callback';
$phone = getenv('EXPECTED_PHONE') ?: null;
if ($phone !== null && !preg_match('/^\+7[0-9]{10}$/D', $phone)) {
    throw new InvalidArgumentException('Invalid EXPECTED_PHONE');
}

$context = stream_context_create(['http' => ['timeout' => 5, 'follow_location' => 0]]);
$json = file_get_contents($issuer . '/.well-known/jwks.json', false, $context);
if ($json === false) throw new RuntimeException('JWKS unavailable');
$keys = json_decode($json, true, flags: JSON_THROW_ON_ERROR)['keys'];
$enc = null;
foreach ($keys as $candidate) {
    if (($candidate['use'] ?? '') === 'enc' && ($candidate['kty'] ?? '') === 'RSA'
        && ($candidate['alg'] ?? '') === 'RSA-OAEP-256' && !empty($candidate['kid'])) {
        $enc = $candidate;
        break;
    }
}
if (!$enc) throw new RuntimeException('Missing encryption key');
$rsa = RSA::loadPublicKeyFormat('JWK', json_encode($enc, JSON_THROW_ON_ERROR))
    ->withPadding(RSA::ENCRYPTION_OAEP)->withHash('sha256')->withMGFHash('sha256');

$state = bin2hex(random_bytes(24));
$nonce = bin2hex(random_bytes(24));
$now = time();
$claims = [
    'iss' => $id, 'client_id' => $id, 'aud' => $issuer, 'iat' => $now, 'exp' => $now + 120,
    'jti' => bin2hex(random_bytes(24)), 'redirect_uri' => $callback, 'state' => $state, 'nonce' => $nonce,
];
if ($phone !== null) $claims['phone'] = $phone;

// Compact JWS. The MAC covers the encoded header and payload.
$key = hash_hkdf('sha256', $secret, 32, 'verificahub-id/authorize/v1', $id);
$input = b64url('{"alg":"HS256","typ":"oauth-authz-req+jwt"}') . '.' .
    b64url(json_encode($claims, JSON_THROW_ON_ERROR));
$signed = $input . '.' . b64url(hash_hmac('sha256', $input, $key, true));

// Compact JWE. Authenticate the encoded header as additional data.
$header = b64url(json_encode([
    'alg' => 'RSA-OAEP-256', 'enc' => 'A256GCM', 'cty' => 'JWT', 'kid' => $enc['kid'],
], JSON_THROW_ON_ERROR));
$cek = random_bytes(32);
$iv = random_bytes(12);
$ciphertext = openssl_encrypt($signed, 'aes-256-gcm', $cek, OPENSSL_RAW_DATA, $iv, $tag, $header, 16);
if ($ciphertext === false) throw new RuntimeException('Encryption failed');
$request = implode('.', [$header, b64url($rsa->encrypt($cek)), b64url($iv), b64url($ciphertext), b64url($tag)]);

// In an application, save $state, $nonce and $phone in the session before redirecting.
echo $hosted . '/authorize?' . http_build_query(['client_id' => $id, 'request' => $request]) . PHP_EOL;
