<?php
// Socket behavior every implementation shares (protocol.md §3.1), against real
// sockets where PHP lets a test observe the result, and through the listen seam
// where it does not.
//
// What this file does NOT prove, and why:
//   - Kernel option values. PHP reads socket options back only through
//     ext/sockets (socket_import_stream + socket_get_option), which is absent
//     here, on the FreeBSD CI runner and in the php:8.5-cli reaper image. The
//     "asks the engine" tests below read the options attached to the real
//     stream, which are what PHP's bind/accept/connect consult to call
//     setsockopt (main/streams/xp_socket.c, main/network.c); they prove the
//     node asks, not that the kernel holds the value. The dual-stack test is the
//     behavioral check for IPV6_V6ONLY, on a host with IPv6.
//   - SO_REUSEADDR and SO_KEEPALIVE. PHP sets SO_REUSEADDR on every stream bind
//     unconditionally and offers no option for SO_KEEPALIVE (left at the
//     kernel's default, off); there is no node code for a test to break.
//   - The listen backlog cannot be read back at all; the interop tier owns it.
//   - The dial rule (resolver order, one at a time, one 5 s deadline) is
//     PHP's own connect loop, with no userland hook to observe or replace.
use Bonemesh\Node;

// Calls a private static method of Node.
function sk_static(string $method, array $args)
{
    $m = new ReflectionMethod(Node::class, $method);
    return $m->invoke(null, ...$args);
}

function sk_cfg(array $extra = []): array
{
    return array_merge(['label' => 'self', 'mesh' => 'm', 'rootPublic' => '', 'cert' => [], 'idPrivate' => ''], $extra);
}

function sk_server($node)
{
    $p = new ReflectionProperty(Node::class, 'server');
    return $p->getValue($node);
}

function sk_port(string $name): int
{
    return (int) substr($name, strrpos($name, ':') + 1);
}

// The independent oracle for "this host has IPv6": a plain bind of [::1],
// through none of the node's code.
function sk_host_has_ipv6(): bool
{
    static $has = null;
    if ($has === null) {
        $s = @stream_socket_server('tcp://[::1]:0');
        $has = $s !== false;
        if ($has) {
            fclose($s);
        }
    }
    return $has;
}

// errno for this OS, duplicated from the spec's names deliberately rather than
// read from Node, so the classifier is checked against an independent table.
function sk_errno(string $name): int
{
    $t = [
        'Linux' => ['EAFNOSUPPORT' => 97, 'EADDRNOTAVAIL' => 99, 'EPROTONOSUPPORT' => 93, 'EADDRINUSE' => 98],
        'BSD' => ['EAFNOSUPPORT' => 47, 'EADDRNOTAVAIL' => 49, 'EPROTONOSUPPORT' => 43, 'EADDRINUSE' => 48],
        'Darwin' => ['EAFNOSUPPORT' => 47, 'EADDRNOTAVAIL' => 49, 'EPROTONOSUPPORT' => 43, 'EADDRINUSE' => 48],
    ];
    if (!isset($t[PHP_OS_FAMILY])) {
        throw new \Exception('no errno table for ' . PHP_OS_FAMILY);
    }
    return $t[PHP_OS_FAMILY][$name];
}

// A fake binder for the listen seam: answers each host from $answers (host =>
// errno; absent = success) and records the hosts it was asked for.
function sk_binder(array $answers, array &$calls): callable
{
    return function (string $host, int $port) use ($answers, &$calls) {
        $calls[] = $host;
        if (array_key_exists($host, $answers)) {
            [$errno, $errstr] = $answers[$host];
            return [false, $errno, $errstr];
        }
        return [fopen('php://memory', 'r'), 0, ''];
    };
}

const SK_NO_V6_TEXT = 'php_network_getaddresses: getaddrinfo for :: failed: Name does not resolve';
// The same host seen by a PHP built without IPv6 support, verbatim from the CI
// runner: its parser cut "[::]:0" at the first colon and resolved "[".
const SK_NO_V6_PARSER_TEXT = 'php_network_getaddresses: getaddrinfo for [ failed: Name does not resolve';

test('socket: an unset listen host binds :: first, and only that when it works', function () {
    $calls = [];
    sk_static('listen', [null, 0, sk_binder([], $calls)]);
    assertEq(['::'], $calls);
});

test('socket: an unset listen host falls back to 0.0.0.0 when the host has no IPv6', function () {
    foreach ([[sk_errno('EAFNOSUPPORT'), 'x'], [sk_errno('EADDRNOTAVAIL'), 'x'], [sk_errno('EPROTONOSUPPORT'), 'x'], [0, SK_NO_V6_TEXT], [0, SK_NO_V6_PARSER_TEXT]] as $why) {
        $calls = [];
        sk_static('listen', [null, 0, sk_binder(['::' => $why], $calls)]);
        assertEq(['::', '0.0.0.0'], $calls, "after errno {$why[0]}");
    }
});

test('socket: an unset listen host does not fall back on any other bind error', function () {
    foreach ([[sk_errno('EADDRINUSE'), 'Address already in use'], [0, 'php_network_getaddresses: getaddrinfo for x failed']] as $why) {
        $calls = [];
        $bind = sk_binder(['::' => $why], $calls);
        assertThrows(fn () => sk_static('listen', [null, 0, $bind]));
        assertEq(['::'], $calls, "after errno {$why[0]}");
    }
});

test('socket: an explicit listen host never falls back', function () {
    foreach (['::', '127.0.0.1', '::1'] as $host) {
        foreach ([[sk_errno('EAFNOSUPPORT'), 'x'], [sk_errno('EADDRNOTAVAIL'), 'x'], [sk_errno('EPROTONOSUPPORT'), 'x'], [0, SK_NO_V6_TEXT], [0, SK_NO_V6_PARSER_TEXT]] as $why) {
            $calls = [];
            $bind = sk_binder([$host => $why], $calls);
            assertThrows(fn () => sk_static('listen', [$host, 0, $bind]), "$host should fail");
            assertEq([$host], $calls, "explicit $host, errno {$why[0]}");
        }
    }
});

test('socket: an IPv6 literal is bracketed for the dial and the bind', function () {
    assertEq('tcp://[::1]:7001', sk_static('tcpAddress', ['::1', 7001]));
    assertEq('tcp://[::1]:7001', sk_static('tcpAddress', ['[::1]', 7001]));
    assertEq('tcp://[::]:0', sk_static('tcpAddress', ['::', 0]));
    assertEq('tcp://127.0.0.1:7001', sk_static('tcpAddress', ['127.0.0.1', 7001]));
    assertEq('tcp://localhost:7001', sk_static('tcpAddress', ['localhost', 7001]));
});

// The real start on this host. With IPv6 the node must hold `::` and still take
// an IPv4 peer, which on FreeBSD (V6ONLY on by default) only clearing V6ONLY
// allows. Without IPv6 it must have fallen back -- through the real engine error,
// not the seam -- to 0.0.0.0, and take the same peer.
test('socket: the default listener (:: dual-stack, or 0.0.0.0 without IPv6) accepts an IPv4 peer', function () {
    $node = Node::start(sk_cfg(), 0);
    try {
        $name = stream_socket_get_name(sk_server($node), false);
        $port = sk_port($name);
        if (sk_host_has_ipv6()) {
            fwrite(STDOUT, "  (this host has IPv6: dual-stack branch)\n");
            assertEq("[::]:$port", $name, 'default bind');
        } else {
            fwrite(STDOUT, "  (this host has no IPv6: fallback branch)\n");
            assertEq("0.0.0.0:$port", $name, 'default bind');
        }
        $c = @stream_socket_client("tcp://127.0.0.1:$port", $errno, $errstr, 2.0);
        assertTrue($c !== false, "IPv4 dial refused: $errstr ($errno)");
        $a = @stream_socket_accept(sk_server($node), 2.0);
        assertTrue($a !== false, 'the IPv4 peer was not accepted');
        fclose($c);
        fclose($a);
    } finally {
        $node->kill();
    }
});

test('socket: listenHost 127.0.0.1 binds IPv4 only', function () {
    $node = Node::start(sk_cfg(['listenHost' => '127.0.0.1']), 0);
    try {
        $name = stream_socket_get_name(sk_server($node), false);
        $port = sk_port($name);
        assertEq("127.0.0.1:$port", $name);
        $c = @stream_socket_client("tcp://127.0.0.1:$port", $errno, $errstr, 2.0);
        assertTrue($c !== false, "IPv4 dial refused: $errstr ($errno)");
        fclose($c);
        if (sk_host_has_ipv6()) {
            fwrite(STDOUT, "  (this host has IPv6: [::1] refusal checked)\n");
            $v6 = @stream_socket_client("tcp://[::1]:$port", $errno, $errstr, 2.0);
            assertTrue($v6 === false, 'a [::1] dial reached an IPv4-only listener');
        } else {
            fwrite(STDOUT, "  (this host has no IPv6: [::1] refusal not checkable)\n");
        }
    } finally {
        $node->kill();
    }
});

test('socket: an explicit listen host that cannot be bound fails the start', function () {
    // 192.0.2.1 (TEST-NET-1) is on no interface: EADDRNOTAVAIL, the same errno
    // as a missing IPv6, and still no fallback for an address the caller set.
    assertThrows(fn () => Node::start(sk_cfg(['listenHost' => '192.0.2.1']), 0), '192.0.2.1 bound');
    if (sk_host_has_ipv6()) {
        $node = Node::start(sk_cfg(['listenHost' => '::']), 0);
        assertTrue(str_starts_with(stream_socket_get_name(sk_server($node), false), '[::]:'));
        $node->kill();
    } else {
        // The real engine error for a host without IPv6, on an address set
        // explicitly: the start fails rather than binding 0.0.0.0.
        assertThrows(fn () => Node::start(sk_cfg(['listenHost' => '::']), 0), ':: fell back');
    }
});

test('socket: the listening socket asks the engine for V6ONLY off, backlog 65535 and NODELAY on accepts', function () {
    foreach ([null, '127.0.0.1'] as $host) {
        $node = Node::start(sk_cfg($host === null ? [] : ['listenHost' => $host]), 0);
        $opts = stream_context_get_options(sk_server($node))['socket'] ?? [];
        $node->kill();
        assertTrue(array_key_exists('ipv6_v6only', $opts) && $opts['ipv6_v6only'] === false, 'ipv6_v6only not cleared for ' . var_export($host, true));
        assertEq(65535, $opts['backlog'] ?? null, 'backlog');
        assertEq(true, $opts['tcp_nodelay'] ?? null, 'tcp_nodelay');
    }
});

test('socket: an accepted socket carries tcp_nodelay into the engine', function () {
    [$node, $ref] = [Node::start(sk_cfg(['listenHost' => '127.0.0.1']), 0), new ReflectionClass(Node::class)];
    try {
        $port = sk_port(stream_socket_get_name(sk_server($node), false));
        $c = stream_socket_client("tcp://127.0.0.1:$port", $errno, $errstr, 2.0);
        $deadline = microtime(true) + 2.0;
        while (feat_prop($node, $ref, 'conns') === [] && microtime(true) < $deadline) {
            feat_invoke($node, $ref, 'accept', []);
            usleep(10000);
        }
        $conns = feat_prop($node, $ref, 'conns');
        assertEq(1, count($conns), 'accepted');
        $sock = array_values($conns)[0]['sock'];
        assertEq(true, stream_context_get_options($sock)['socket']['tcp_nodelay'] ?? null);
        fclose($c);
    } finally {
        $node->kill();
    }
});

test('socket: a dialed socket asks for tcp_nodelay', function () {
    $srv = stream_socket_server('tcp://127.0.0.1:0');
    $port = sk_port(stream_socket_get_name($srv, false));
    $sock = sk_static('dial', ['127.0.0.1', $port]);
    assertEq(true, stream_context_get_options($sock)['socket']['tcp_nodelay'] ?? null);
    fclose($sock);
    fclose($srv);
});

// The interop driver's --listen-host reaches the node on every subcommand that
// starts a listener. An unbindable address must fail each of them, naming it; a
// driver that dropped the flag would bind the default and carry on.
function sk_driver(array $args, float $timeout = 20.0): array
{
    $dir = sys_get_temp_dir() . '/bm-sk-' . bin2hex(random_bytes(4));
    mkdir($dir);
    file_put_contents("$dir/cert.json", json_encode(['label' => 'drv']));
    file_put_contents("$dir/root.pub", '');
    file_put_contents("$dir/id.priv", '');
    file_put_contents("$dir/msg.json", '{}');
    $common = ['--mesh', 'm', '--cert', "$dir/cert.json", '--root-pub', "$dir/root.pub", '--id-priv', "$dir/id.priv", '--out', "$dir/out", '--message', "$dir/msg.json"];
    $argv = array_merge([PHP_BINARY, __DIR__ . '/../bin/interop_node.php'], $args, $common);
    $p = proc_open($argv, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($p);
    array_map('unlink', glob("$dir/*"));
    rmdir($dir);
    return [$rc, $out];
}

test('socket: the interop driver passes --listen-host to listen, connect and mesh', function () {
    foreach ([
        ['listen', '--port', '0', '--seconds', '0.2'],
        ['connect', '--host', '127.0.0.1', '--port', '1', '--to', 'x', '--seconds', '0.2'],
        ['mesh', '--seconds', '0.2'],
    ] as $args) {
        [$rc, $out] = sk_driver(array_merge($args, ['--listen-host', '192.0.2.1']));
        assertTrue($rc !== 0, "{$args[0]} ignored --listen-host 192.0.2.1 (rc 0)");
        assertTrue(str_contains($out, 'listen failed on 192.0.2.1'), "{$args[0]}: $out");
    }
    // Control: the same listen without the flag starts and exits cleanly, so the
    // failures above are the flag's and not the fixture's.
    [$rc, $out] = sk_driver(['listen', '--port', '0', '--seconds', '0.2']);
    assertEq(0, $rc, "listen control: $out");
});
