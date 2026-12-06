<?php
declare(strict_types=1);

namespace SecureGate\Services;

use SecureGate\Core\SecurityException;

/**
 * RFC 6238 TOTP & AES-256-GCM Secret Encryption Service (Layer 2: MFA).
 */
class TotpService
{
    private const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    private string $encKey;
    private int $period;
    private int $digits;
    private int $window;
    private string $issuer;

    public function __construct(string $appKey, array $mfaConfig = [])
    {
        $this->encKey = hash('sha256', $appKey, true);
        $this->period = (int) ($mfaConfig['totp_period'] ?? 30);
        $this->digits = (int) ($mfaConfig['totp_digits'] ?? 6);
        $this->window = (int) ($mfaConfig['totp_window'] ?? 1);
        $this->issuer = (string) ($mfaConfig['issuer'] ?? 'SecureGate IAM');
    }

    public function generateSecret(int $byteLength = 20): string
    {
        return $this->base32Encode(random_bytes($byteLength));
    }

    public function encryptSecret(string $secret): array
    {
        $iv = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt(
            $secret,
            'aes-256-gcm',
            $this->encKey,
            OPENSSL_RAW_DATA,
            $iv,
            $tag
        );
        if ($ciphertext === false || $tag === '') {
            throw new SecurityException('Failed to encrypt MFA secret.', 500);
        }
        return [
            'ciphertext' => $ciphertext,
            'iv'         => $iv,
            'tag'        => $tag,
        ];
    }

    public function decryptSecret(string $ciphertext, string $iv, string $tag): string
    {
        $plaintext = openssl_decrypt(
            $ciphertext,
            'aes-256-gcm',
            $this->encKey,
            OPENSSL_RAW_DATA,
            $iv,
            $tag
        );
        if ($plaintext === false) {
            throw new SecurityException('Unable to decrypt MFA secret.', 500);
        }
        return $plaintext;
    }

    public function getCode(string $base32Secret, ?int $timestamp = null): string
    {
        $ts = $timestamp ?? time();
        $counter = intdiv($ts, $this->period);
        return $this->hotp($base32Secret, $counter);
    }

    public function verifyCode(string $base32Secret, string $submittedCode, ?int $window = null, ?int $timestamp = null): bool
    {
        $clean = preg_replace('/\s+/', '', $submittedCode) ?? '';
        if (!preg_match('/^\d{' . $this->digits . '}$/', $clean)) {
            return false;
        }

        $ts = $timestamp ?? time();
        $w = $window ?? $this->window;
        $currentCounter = intdiv($ts, $this->period);

        for ($offset = -$w; $offset <= $w; $offset++) {
            $expected = $this->hotp($base32Secret, $currentCounter + $offset);
            if (hash_equals($expected, $clean)) {
                return true;
            }
        }
        return false;
    }

    public function getOtpAuthUri(string $accountName, string $base32Secret): string
    {
        $label = rawurlencode($this->issuer . ':' . $accountName);
        $issuer = rawurlencode($this->issuer);
        return sprintf(
            'otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d',
            $label,
            $base32Secret,
            $issuer,
            $this->digits,
            $this->period
        );
    }

    public function generateRecoveryCodes(int $count = 8, ?callable $hasher = null): array
    {
        $plain = [];
        $hashes = [];
        for ($i = 0; $i < $count; $i++) {
            $raw = strtoupper(bin2hex(random_bytes(4)));
            $formatted = substr($raw, 0, 4) . '-' . substr($raw, 4, 4);
            $plain[] = $formatted;
            $hashes[] = $hasher ? $hasher($formatted) : password_hash($formatted, PASSWORD_DEFAULT);
        }
        return ['plain' => $plain, 'hashes' => $hashes];
    }

    private function hotp(string $base32Secret, int $counter): string
    {
        $key = $this->base32Decode($base32Secret);
        // 64-bit big-endian counter
        $high = ($counter & 0xffffffff00000000) >> 32;
        $low = $counter & 0xffffffff;
        $binCounter = pack('NN', $high, $low);

        $hash = hash_hmac('sha1', $binCounter, $key, true);
        $offset = ord($hash[19]) & 0x0f;
        $binary = ((ord($hash[$offset]) & 0x7f) << 24)
            | ((ord($hash[$offset + 1]) & 0xff) << 16)
            | ((ord($hash[$offset + 2]) & 0xff) << 8)
            | (ord($hash[$offset + 3]) & 0xff);

        $otp = $binary % (10 ** $this->digits);
        return str_pad((string) $otp, $this->digits, '0', STR_PAD_LEFT);
    }

    public function base32Encode(string $data): string
    {
        if ($data === '') {
            return '';
        }
        $binaryString = '';
        $len = strlen($data);
        for ($i = 0; $i < $len; $i++) {
            $binaryString .= str_pad(decbin(ord($data[$i])), 8, '0', STR_PAD_LEFT);
        }
        $fiveBitChunks = str_split($binaryString, 5);
        $encoded = '';
        foreach ($fiveBitChunks as $chunk) {
            $chunk = str_pad($chunk, 5, '0', STR_PAD_RIGHT);
            $encoded .= self::BASE32_ALPHABET[bindec($chunk)];
        }
        return $encoded;
    }

    public function base32Decode(string $base32): string
    {
        $clean = strtoupper(preg_replace('/[^A-Z2-7]/i', '', $base32) ?? '');
        if ($clean === '') {
            return '';
        }
        $binaryString = '';
        $len = strlen($clean);
        for ($i = 0; $i < $len; $i++) {
            $idx = strpos(self::BASE32_ALPHABET, $clean[$i]);
            if ($idx === false) {
                continue;
            }
            $binaryString .= str_pad(decbin($idx), 5, '0', STR_PAD_LEFT);
        }
        $bytes = str_split($binaryString, 8);
        $decoded = '';
        foreach ($bytes as $byte) {
            if (strlen($byte) === 8) {
                $decoded .= chr(bindec($byte));
            }
        }
        return $decoded;
    }
}
