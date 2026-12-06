<?php
declare(strict_types=1);

namespace SecureGate\Helpers;

/**
 * Pure-PHP QR Code SVG Generator (ISO/IEC 18004 Byte Mode, ECC Level L).
 * Keeps TOTP enrollment secrets strictly local (never calls external QR APIs).
 */
class QrCode
{
    // Version 1..10 capacities in bytes for ECC Level L (with 8-bit char count indicator for V1..V9, 16-bit for V10+)
    private const VERSION_DATA_CODEWORDS_L = [
        1 => 19, 2 => 34, 3 => 55, 4 => 80, 5 => 108,
        6 => 136, 7 => 156, 8 => 194, 9 => 232, 10 => 274,
    ];

    private const VERSION_ECC_CODEWORDS_L = [
        1 => 7, 2 => 10, 3 => 15, 4 => 20, 5 => 26,
        6 => 18, 7 => 20, 8 => 24, 9 => 30, 10 => 18,
    ];

    // Number of blocks for ECC Level L: [group1Blocks, group1DataCw, group2Blocks, group2DataCw]
    private const VERSION_BLOCKS_L = [
        1  => [1, 19, 0, 0],
        2  => [1, 34, 0, 0],
        3  => [1, 55, 0, 0],
        4  => [1, 80, 0, 0],
        5  => [1, 108, 0, 0],
        6  => [2, 68, 0, 0],
        7  => [2, 78, 0, 0],
        8  => [2, 97, 0, 0],
        9  => [2, 116, 0, 0],
        10 => [2, 68, 2, 69],
    ];

    private const ALIGNMENT_POSITIONS = [
        1 => [],
        2 => [6, 18],
        3 => [6, 22],
        4 => [6, 26],
        5 => [6, 30],
        6 => [6, 34],
        7 => [6, 22, 38],
        8 => [6, 24, 42],
        9 => [6, 26, 46],
        10 => [6, 28, 50],
    ];

    public static function toSvg(string $data, int $moduleSize = 5, int $quietZone = 4): string
    {
        $matrix = self::encode($data);
        $size = count($matrix);
        $dim = ($size + $quietZone * 2) * $moduleSize;

        $paths = [];
        for ($y = 0; $y < $size; $y++) {
            for ($x = 0; $x < $size; $x++) {
                if ($matrix[$y][$x] === 1) {
                    $px = ($x + $quietZone) * $moduleSize;
                    $py = ($y + $quietZone) * $moduleSize;
                    $paths[] = "M{$px},{$py}h{$moduleSize}v{$moduleSize}h-{$moduleSize}z";
                }
            }
        }

        $d = implode('', $paths);
        return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' . $dim . ' ' . $dim . '" width="' . $dim . '" height="' . $dim . '" role="img" aria-label="TOTP MFA QR Code">'
            . '<rect width="100%" height="100%" fill="#ffffff"/>'
            . '<path d="' . $d . '" fill="#0f172a"/>'
            . '</svg>';
    }

    public static function encode(string $data): array
    {
        $bytes = array_values(unpack('C*', $data) ?: []);
        $len = count($bytes);

        $version = 1;
        for ($v = 1; $v <= 10; $v++) {
            $overheadBits = 4 + ($v <= 9 ? 8 : 16);
            $capacityBits = self::VERSION_DATA_CODEWORDS_L[$v] * 8;
            if (($overheadBits + $len * 8) <= $capacityBits) {
                $version = $v;
                break;
            }
            if ($v === 10) {
                throw new \InvalidArgumentException('QR payload exceeds supported Version 10 capacity.');
            }
        }

        $totalDataCw = self::VERSION_DATA_CODEWORDS_L[$version];
        $bits = [];

        // Mode indicator: Byte (0100)
        self::pushBits($bits, 0b0100, 4);
        // Character count indicator
        self::pushBits($bits, $len, $version <= 9 ? 8 : 16);
        foreach ($bytes as $b) {
            self::pushBits($bits, $b, 8);
        }

        $maxBits = $totalDataCw * 8;
        $terminatorLen = min(4, $maxBits - count($bits));
        self::pushBits($bits, 0, $terminatorLen);

        while (count($bits) % 8 !== 0) {
            $bits[] = 0;
        }

        $dataCodewords = [];
        for ($i = 0; $i < count($bits); $i += 8) {
            $val = 0;
            for ($j = 0; $j < 8; $j++) {
                $val = ($val << 1) | $bits[$i + $j];
            }
            $dataCodewords[] = $val;
        }

        $padBytes = [0xEC, 0x11];
        $padIdx = 0;
        while (count($dataCodewords) < $totalDataCw) {
            $dataCodewords[] = $padBytes[$padIdx % 2];
            $padIdx++;
        }

        $finalCodewords = self::buildErrorCorrectionCodewords($version, $dataCodewords);
        $size = 17 + 4 * $version;
        $grid = array_fill(0, $size, array_fill(0, $size, null));
        $reserved = array_fill(0, $size, array_fill(0, $size, false));

        self::placeFinder($grid, $reserved, 0, 0);
        self::placeFinder($grid, $reserved, $size - 7, 0);
        self::placeFinder($grid, $reserved, 0, $size - 7);
        self::placeSeparators($grid, $reserved, $size);
        self::placeTimingPatterns($grid, $reserved, $size);
        self::placeAlignmentPatterns($grid, $reserved, $version);
        self::reserveFormatAreas($grid, $reserved, $size, $version);

        self::placeDataBits($grid, $reserved, $size, $finalCodewords);

        // Apply Mask 0 ((r + c) % 2 == 0) or best mask among 0..7
        $bestMask = 0;
        $bestPenalty = PHP_INT_MAX;
        $bestGrid = $grid;

        for ($mask = 0; $mask < 8; $mask++) {
            $candidate = self::applyMask($grid, $reserved, $size, $mask);
            self::writeFormatInfo($candidate, $size, 0b01, $mask); // ECC L = 01
            $penalty = self::scorePenalty($candidate, $size);
            if ($penalty < $bestPenalty) {
                $bestPenalty = $penalty;
                $bestMask = $mask;
                $bestGrid = $candidate;
            }
        }

        self::writeFormatInfo($bestGrid, $size, 0b01, $bestMask);
        return $bestGrid;
    }

    private static function pushBits(array &$bits, int $val, int $len): void
    {
        for ($i = $len - 1; $i >= 0; $i--) {
            $bits[] = ($val >> $i) & 1;
        }
    }

    private static function buildErrorCorrectionCodewords(int $version, array $dataCodewords): array
    {
        [$b1, $c1, $b2, $c2] = self::VERSION_BLOCKS_L[$version];
        $eccLen = self::VERSION_ECC_CODEWORDS_L[$version];

        $dataBlocks = [];
        $eccBlocks = [];
        $offset = 0;

        for ($i = 0; $i < $b1; $i++) {
            $block = array_slice($dataCodewords, $offset, $c1);
            $offset += $c1;
            $dataBlocks[] = $block;
            $eccBlocks[] = self::rsCompute($block, $eccLen);
        }
        for ($i = 0; $i < $b2; $i++) {
            $block = array_slice($dataCodewords, $offset, $c2);
            $offset += $c2;
            $dataBlocks[] = $block;
            $eccBlocks[] = self::rsCompute($block, $eccLen);
        }

        $result = [];
        $maxDataLen = max($c1, $c2);
        for ($i = 0; $i < $maxDataLen; $i++) {
            foreach ($dataBlocks as $block) {
                if (isset($block[$i])) {
                    $result[] = $block[$i];
                }
            }
        }
        for ($i = 0; $i < $eccLen; $i++) {
            foreach ($eccBlocks as $eblock) {
                $result[] = $eblock[$i];
            }
        }
        return $result;
    }

    private static function gfTables(): array
    {
        static $tables = null;
        if ($tables !== null) {
            return $tables;
        }
        $exp = array_fill(0, 512, 0);
        $log = array_fill(0, 256, 0);
        $x = 1;
        for ($i = 0; $i < 255; $i++) {
            $exp[$i] = $x;
            $log[$x] = $i;
            $x <<= 1;
            if ($x & 0x100) {
                $x ^= 0x11D;
            }
        }
        for ($i = 255; $i < 512; $i++) {
            $exp[$i] = $exp[$i - 255];
        }
        $tables = [$exp, $log];
        return $tables;
    }

    private static function gfMul(int $a, int $b): int
    {
        if ($a === 0 || $b === 0) {
            return 0;
        }
        [$exp, $log] = self::gfTables();
        return $exp[$log[$a] + $log[$b]];
    }

    private static function rsGeneratorPoly(int $degree): array
    {
        [$exp] = self::gfTables();
        $poly = [1];
        for ($i = 0; $i < $degree; $i++) {
            $next = array_fill(0, count($poly) + 1, 0);
            $factor = $exp[$i];
            for ($j = 0; $j < count($poly); $j++) {
                $next[$j] ^= $poly[$j];
                $next[$j + 1] ^= self::gfMul($poly[$j], $factor);
            }
            $poly = $next;
        }
        return $poly;
    }

    private static function rsCompute(array $data, int $eccLen): array
    {
        $gen = self::rsGeneratorPoly($eccLen);
        $rem = array_merge($data, array_fill(0, $eccLen, 0));
        $dataLen = count($data);

        for ($i = 0; $i < $dataLen; $i++) {
            $coef = $rem[$i];
            if ($coef !== 0) {
                for ($j = 0; $j < count($gen); $j++) {
                    $rem[$i + $j] ^= self::gfMul($gen[$j], $coef);
                }
            }
        }
        return array_slice($rem, $dataLen);
    }

    private static function placeFinder(array &$grid, array &$reserved, int $x0, int $y0): void
    {
        for ($dy = 0; $dy < 7; $dy++) {
            for ($dx = 0; $dx < 7; $dx++) {
                $isDark = ($dx === 0 || $dx === 6 || $dy === 0 || $dy === 6 || ($dx >= 2 && $dx <= 4 && $dy >= 2 && $dy <= 4)) ? 1 : 0;
                $grid[$y0 + $dy][$x0 + $dx] = $isDark;
                $reserved[$y0 + $dy][$x0 + $dx] = true;
            }
        }
    }

    private static function placeSeparators(array &$grid, array &$reserved, int $size): void
    {
        for ($i = 0; $i < 8; $i++) {
            // Top-left
            $grid[7][$i] = 0; $reserved[7][$i] = true;
            $grid[$i][7] = 0; $reserved[$i][7] = true;
            // Top-right
            $grid[7][$size - 8 + $i] = 0; $reserved[7][$size - 8 + $i] = true;
            $grid[$i][$size - 8] = 0; $reserved[$i][$size - 8] = true;
            // Bottom-left
            $grid[$size - 8][$i] = 0; $reserved[$size - 8][$i] = true;
            $grid[$size - 8 + $i][7] = 0; $reserved[$size - 8 + $i][7] = true;
        }
    }

    private static function placeTimingPatterns(array &$grid, array &$reserved, int $size): void
    {
        for ($i = 8; $i < $size - 8; $i++) {
            $bit = ($i % 2 === 0) ? 1 : 0;
            if (!$reserved[6][$i]) {
                $grid[6][$i] = $bit;
                $reserved[6][$i] = true;
            }
            if (!$reserved[$i][6]) {
                $grid[$i][6] = $bit;
                $reserved[$i][6] = true;
            }
        }
    }

    private static function placeAlignmentPatterns(array &$grid, array &$reserved, int $version): void
    {
        $pos = self::ALIGNMENT_POSITIONS[$version] ?? [];
        $count = count($pos);
        for ($i = 0; $i < $count; $i++) {
            for ($j = 0; $j < $count; $j++) {
                $cy = $pos[$i];
                $cx = $pos[$j];
                if ($reserved[$cy][$cx]) {
                    continue;
                }
                for ($dy = -2; $dy <= 2; $dy++) {
                    for ($dx = -2; $dx <= 2; $dx++) {
                        $isDark = (abs($dx) === 2 || abs($dy) === 2 || ($dx === 0 && $dy === 0)) ? 1 : 0;
                        $grid[$cy + $dy][$cx + $dx] = $isDark;
                        $reserved[$cy + $dy][$cx + $dx] = true;
                    }
                }
            }
        }
    }

    private static function reserveFormatAreas(array &$grid, array &$reserved, int $size, int $version): void
    {
        for ($i = 0; $i <= 8; $i++) {
            if (!$reserved[8][$i]) {
                $grid[8][$i] = 0;
                $reserved[8][$i] = true;
            }
            if (!$reserved[$i][8]) {
                $grid[$i][8] = 0;
                $reserved[$i][8] = true;
            }
        }
        for ($i = 0; $i < 8; $i++) {
            $grid[8][$size - 1 - $i] = 0;
            $reserved[8][$size - 1 - $i] = true;
        }
        for ($i = 0; $i < 7; $i++) {
            $grid[$size - 1 - $i][8] = 0;
            $reserved[$size - 1 - $i][8] = true;
        }
        // Dark module
        $grid[4 * $version + 9][8] = 1;
        $reserved[4 * $version + 9][8] = true;

        // Reserve version info area for V7..V10
        if ($version >= 7) {
            $versionBits = self::computeVersionInfo($version);
            for ($i = 0; $i < 18; $i++) {
                $bit = ($versionBits >> $i) & 1;
                $r = intdiv($i, 3);
                $c = $size - 11 + ($i % 3);
                $grid[$r][$c] = $bit;
                $reserved[$r][$c] = true;
                $grid[$c][$r] = $bit;
                $reserved[$c][$r] = true;
            }
        }
    }

    private static function computeVersionInfo(int $version): int
    {
        $d = $version << 12;
        $g = 0b1111100100101;
        for ($i = 17; $i >= 12; $i--) {
            if (($d >> $i) & 1) {
                $d ^= ($g << ($i - 12));
            }
        }
        return ($version << 12) | $d;
    }

    private static function placeDataBits(array &$grid, array $reserved, int $size, array $codewords): void
    {
        $bits = [];
        foreach ($codewords as $cw) {
            for ($i = 7; $i >= 0; $i--) {
                $bits[] = ($cw >> $i) & 1;
            }
        }

        $bitIdx = 0;
        $totalBits = count($bits);
        $upward = true;
        for ($col = $size - 1; $col > 0; $col -= 2) {
            if ($col === 6) {
                $col--;
            }
            for ($rowStep = 0; $rowStep < $size; $rowStep++) {
                $row = $upward ? ($size - 1 - $rowStep) : $rowStep;
                for ($dx = 0; $dx < 2; $dx++) {
                    $c = $col - $dx;
                    if (!$reserved[$row][$c]) {
                        $grid[$row][$c] = ($bitIdx < $totalBits) ? $bits[$bitIdx++] : 0;
                    }
                }
            }
            $upward = !$upward;
        }
    }

    private static function applyMask(array $grid, array $reserved, int $size, int $mask): array
    {
        $out = $grid;
        for ($r = 0; $r < $size; $r++) {
            for ($c = 0; $c < $size; $c++) {
                if ($reserved[$r][$c]) {
                    continue;
                }
                $invert = match ($mask) {
                    0 => (($r + $c) % 2) === 0,
                    1 => ($r % 2) === 0,
                    2 => ($c % 3) === 0,
                    3 => (($r + $c) % 3) === 0,
                    4 => ((intdiv($r, 2) + intdiv($c, 3)) % 2) === 0,
                    5 => ((($r * $c) % 2) + (($r * $c) % 3)) === 0,
                    6 => (((($r * $c) % 2) + (($r * $c) % 3)) % 2) === 0,
                    7 => (((($r + $c) % 2) + (($r * $c) % 3)) % 2) === 0,
                    default => false,
                };
                if ($invert) {
                    $out[$r][$c] = $out[$r][$c] ? 0 : 1;
                }
            }
        }
        return $out;
    }

    private static function writeFormatInfo(array &$grid, int $size, int $eccBits, int $mask): void
    {
        $data = ($eccBits << 3) | $mask;
        $rem = $data << 10;
        $gen = 0b10100110111;
        for ($i = 14; $i >= 10; $i--) {
            if (($rem >> $i) & 1) {
                $rem ^= ($gen << ($i - 10));
            }
        }
        $format = (($data << 10) | $rem) ^ 0b101010000010010;

        $coords1 = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
        $coords2 = [
            [$size-1,8],[$size-2,8],[$size-3,8],[$size-4,8],[$size-5,8],[$size-6,8],[$size-7,8],
            [8,$size-8],[8,$size-7],[8,$size-6],[8,$size-5],[8,$size-4],[8,$size-3],[8,$size-2],[8,$size-1],
        ];

        for ($i = 0; $i < 15; $i++) {
            $bit = ($format >> $i) & 1;
            [$r1, $c1] = $coords1[$i];
            [$r2, $c2] = $coords2[$i];
            $grid[$r1][$c1] = $bit;
            $grid[$r2][$c2] = $bit;
        }
    }

    private static function scorePenalty(array $grid, int $size): int
    {
        $penalty = 0;
        for ($r = 0; $r < $size; $r++) {
            $run = 1;
            for ($c = 1; $c < $size; $c++) {
                if ($grid[$r][$c] === $grid[$r][$c - 1]) {
                    $run++;
                } else {
                    if ($run >= 5) {
                        $penalty += 3 + ($run - 5);
                    }
                    $run = 1;
                }
            }
            if ($run >= 5) {
                $penalty += 3 + ($run - 5);
            }
        }
        for ($c = 0; $c < $size; $c++) {
            $run = 1;
            for ($r = 1; $r < $size; $r++) {
                if ($grid[$r][$c] === $grid[$r - 1][$c]) {
                    $run++;
                } else {
                    if ($run >= 5) {
                        $penalty += 3 + ($run - 5);
                    }
                    $run = 1;
                }
            }
            if ($run >= 5) {
                $penalty += 3 + ($run - 5);
            }
        }
        return $penalty;
    }
}
