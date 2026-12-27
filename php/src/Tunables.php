<?php
namespace Bonemesh;

// Operational knobs (protocol.md §0): local behavior, never part of the wire
// contract, read once from the environment at node start. Two nodes with
// different values still interoperate.
final class Tunables
{
    /** @return array<string,int|string> */
    public static function load(): array
    {
        return [
            'probeTimeoutMs' => self::envInt('BONEMESH_PROBE_TIMEOUT_MS', 15000),
            'idleMs'         => self::envInt('BONEMESH_IDLE_MS', 0),
            'retryBaseMs'    => self::envInt('BONEMESH_RETRY_BASE_MS', 500),
            'retryCapMs'     => self::envInt('BONEMESH_RETRY_CAP_MS', 30000),
            'retryMaxMs'     => self::envInt('BONEMESH_RETRY_MAX_MS', 60000),
            'rekeyMs'        => self::envInt('BONEMESH_REKEY_MS', 3600000),
            'rekeyFrames'    => self::envInt('BONEMESH_REKEY_FRAMES', 65536),
            'rekeyTimeoutMs' => self::envInt('BONEMESH_REKEY_TIMEOUT_MS', 10000),
            'keylogPath'     => (string) (getenv('BONEMESH_KEYLOG') ?: ''),
            // An app send waits in the retry queue while its link holds this many
            // unwritten bytes (protocol.md §7, D27); 0 = no mark.
            'sendHwm'        => self::envInt('BONEMESH_SEND_HWM_BYTES', 1048576),
        ];
    }

    private static function envInt(string $name, int $fallback): int
    {
        $v = getenv($name);
        if ($v === false) {
            return $fallback;
        }
        return self::parse($v) ?? $fallback;
    }

    /**
     * How a BONEMESH_* integer tunable's value is read (protocol.md §0; the cases
     * are pinned by spec/corpus/tunables.json): an optional minus sign, then one
     * or more ASCII digits 0-9, and nothing else, with a value that fits a signed
     * 64-bit integer. Null means refused, so the caller uses the default.
     *
     * Not API: public only so the corpus checker (bin/interop_checks.php) can
     * reach it. Before 3.3.4 the pattern ended in `$`, which also matches before
     * a trailing newline, and an `(int)` cast saturates a value past
     * PHP_INT_MAX, so "12\n" read 12 and an out-of-range value read the maximum.
     */
    public static function parse(string $v): ?int
    {
        // \A and \z, not ^ and $; no /u, so [0-9] is these ten bytes only.
        if (preg_match('/\A-?[0-9]+\z/', $v) !== 1) {
            return null;
        }
        $neg = $v[0] === '-';
        $digits = ltrim($neg ? substr($v, 1) : $v, '0');
        // Compared as digit strings, because the int cast is what saturates.
        $limit = $neg ? '9223372036854775808' : '9223372036854775807';
        if (strlen($digits) > strlen($limit)
            || (strlen($digits) === strlen($limit) && strcmp($digits, $limit) > 0)) {
            return null;
        }
        return (int) $v;
    }
}
