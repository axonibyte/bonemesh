<?php
// Tiny dependency-free test harness. Each test file calls test('name', fn);
// tests/run.php includes the files and reports. Keeps the port free of Composer
// and PHPUnit — nothing to vendor for the reaper tenant.

$GLOBALS['__bm_tests'] = ['pass' => 0, 'fail' => 0, 'skip' => 0];

// A test that cannot run here says why and is counted, never passed: the
// summary line names how many were skipped, and each prints SKIP with its
// reason (the PHP counterpart of pytest's skip with a reason).
final class TestSkipped extends \Exception
{
}

function skipTest(string $why): never
{
    throw new TestSkipped($why);
}

function test(string $name, callable $fn): void
{
    try {
        $fn();
        $GLOBALS['__bm_tests']['pass']++;
        fwrite(STDOUT, "PASS $name\n");
    } catch (TestSkipped $e) {
        $GLOBALS['__bm_tests']['skip']++;
        fwrite(STDOUT, "SKIP $name: " . $e->getMessage() . "\n");
    } catch (\Throwable $e) {
        $GLOBALS['__bm_tests']['fail']++;
        fwrite(STDOUT, "FAIL $name: " . $e->getMessage() . "\n");
    }
}

// A connected pair of stream sockets for a test. Unix-domain where PHP offers it;
// PHP on Windows makes socket pairs only over loopback TCP (STREAM_PF_INET), and
// fails a STREAM_PF_UNIX request.
function test_socket_pair(): array
{
    $pair = stream_socket_pair(PHP_OS_FAMILY === 'Windows' ? STREAM_PF_INET : STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
    if ($pair === false) {
        throw new \Exception('stream_socket_pair failed');
    }
    return $pair;
}

function assertTrue($cond, string $msg = ''): void
{
    if (!$cond) {
        throw new \Exception($msg !== '' ? $msg : 'assertTrue failed');
    }
}

function assertEq($expected, $actual, string $msg = ''): void
{
    if ($expected !== $actual) {
        $e = is_string($expected) ? $expected : var_export($expected, true);
        $a = is_string($actual) ? $actual : var_export($actual, true);
        throw new \Exception(($msg !== '' ? $msg : 'not equal') . " (expected=$e actual=$a)");
    }
}

function assertNull($v, string $msg = ''): void
{
    if ($v !== null) {
        throw new \Exception($msg !== '' ? $msg : 'expected null, got ' . var_export($v, true));
    }
}

function assertNotNull($v, string $msg = ''): void
{
    if ($v === null) {
        throw new \Exception($msg !== '' ? $msg : 'expected non-null');
    }
}

function assertThrows(callable $fn, string $msg = ''): void
{
    try {
        $fn();
    } catch (\Throwable $e) {
        return;
    }
    throw new \Exception($msg !== '' ? $msg : 'expected an exception');
}

function test_summary(): int
{
    $t = $GLOBALS['__bm_tests'];
    $total = $t['pass'] + $t['fail'] + $t['skip'];
    fwrite(STDOUT, "\ntests $total  pass {$t['pass']}  fail {$t['fail']}  skip {$t['skip']}\n");
    return $t['fail'] > 0 ? 1 : 0;
}
