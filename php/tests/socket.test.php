<?php
// Socket behavior every implementation shares (protocol.md §3.1), against real
// sockets, with every option read back from the kernel through ext/sockets,
// which the port requires (issue #19), and through the listen, connect and
// resolver seams where a real host cannot show the case.
//
// What this file does NOT prove, and why:
//   - The listen backlog cannot be read back at all; the interop tier owns it.
//   - That SO_REUSEADDR went on BEFORE the bind, other than by construction:
//     the node sets it on a socket it has not bound yet, and the readback shows
//     it set, which PHP's stream layer is no longer there to do.
//   - The dial deadline against a real DNS server that never answers; the
//     seam's resolver that never answers stands in for it here, and interop
//     tier 15 owns the outside view (issue #16).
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

// The option as the kernel holds it, through ext/sockets and none of the node's
// code. Nonzero means on: BSDs return the option's flag bit.
function sk_opt($stream, int $opt, int $level = SOL_SOCKET): int
{
    $v = socket_get_option(socket_import_stream($stream), $level, $opt);
    if ($v === false) {
        throw new \Exception("getsockopt $opt failed");
    }
    return $v;
}

function sk_set($stream, int $opt, int $value): void
{
    if (!socket_set_option(socket_import_stream($stream), SOL_SOCKET, $opt, $value)) {
        throw new \Exception("setsockopt $opt failed");
    }
    assertEq($value !== 0, sk_opt($stream, $opt) !== 0, "fixture: setsockopt $opt=$value did not take");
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
// read from Node or ext/sockets, so the classifier is checked against an
// independent table.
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
        return [stream_socket_server('tcp://127.0.0.1:0'), 0, ''];
    };
}

test('socket: an unset listen host binds :: first, and only that when it works', function () {
    $calls = [];
    sk_static('listen', [null, 0, sk_binder([], $calls)]);
    assertEq(['::'], $calls);
});

test('socket: an unset listen host falls back to 0.0.0.0 when the host has no IPv6', function () {
    foreach ([sk_errno('EAFNOSUPPORT'), sk_errno('EADDRNOTAVAIL'), sk_errno('EPROTONOSUPPORT')] as $errno) {
        $calls = [];
        sk_static('listen', [null, 0, sk_binder(['::' => [$errno, 'x']], $calls)]);
        assertEq(['::', '0.0.0.0'], $calls, "after errno $errno");
    }
});

// A PHP built without IPv6 support (the FreeBSD CI runner's) defines no
// AF_INET6; the real binder must then answer as a host without IPv6 does.
test('socket: a PHP without IPv6 support binds 0.0.0.0 for an unset host', function () {
    // Its own answer first: EAFNOSUPPORT, saying why, before any socket is
    // made (a host without IPv6 would otherwise answer for it).
    [$sock, $errno, $errstr] = sk_static('bindListener', ['::', 0, false]);
    assertEq([false, sk_errno('EAFNOSUPPORT')], [$sock, $errno]);
    assertTrue(str_contains($errstr, 'without IPv6 support'), $errstr);
    $calls = [];
    $bind = function (string $host, int $port) use (&$calls) {
        $calls[] = $host;
        return sk_static('bindListener', [$host, $port, false]);
    };
    $sock = sk_static('listen', [null, 0, $bind]);
    assertEq(['::', '0.0.0.0'], $calls);
    assertTrue(str_starts_with(stream_socket_get_name($sock, false), '0.0.0.0:'), 'not bound to 0.0.0.0');
    fclose($sock);
    assertThrows(fn () => sk_static('listen', ['::', 0, $bind]), 'an explicit :: fell back');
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
        foreach ([sk_errno('EAFNOSUPPORT'), sk_errno('EADDRNOTAVAIL'), sk_errno('EPROTONOSUPPORT')] as $errno) {
            $calls = [];
            $bind = sk_binder([$host => [$errno, 'x']], $calls);
            assertThrows(fn () => sk_static('listen', [$host, 0, $bind]), "$host should fail");
            assertEq([$host], $calls, "explicit $host, errno $errno");
        }
    }
});

// Listen host (§3.1): a literal IP address, never a name, refused before any
// socket is made; the empty string means unset. The same vectors are in every
// port's suite, written out rather than shared.
const SK_LISTEN_HOSTS_ACCEPTED = ['127.0.0.1', '0.0.0.0', '::', '::1', '2001:DB8::1', '1:2:3:4:5:6:1.2.3.4'];
const SK_LISTEN_HOSTS_REFUSED = [
    'localhost', 'peer.example', '127.1', '01.2.3.4', '1.2.3.256', '1.2.3.4.5',
    '[::1]', 'fe80::1%1', '::ffff:127.0.0.1', ' 127.0.0.1', '127.0.0.1 ',
];

test('socket: a listen host is a literal IP address', function () {
    foreach (SK_LISTEN_HOSTS_ACCEPTED as $h) {
        sk_static('listenAddress', [$h]);
    }
    foreach (SK_LISTEN_HOSTS_REFUSED as $h) {
        assertThrows(fn () => sk_static('listenAddress', [$h]), "listen host \"$h\" accepted");
    }
});

test('socket: a listen host that is not a literal is refused before any socket', function () {
    foreach (SK_LISTEN_HOSTS_REFUSED as $h) {
        $calls = [];
        $msg = '';
        try {
            sk_static('listen', [$h, 0, sk_binder([], $calls)]);
        } catch (\InvalidArgumentException $e) {
            $msg = $e->getMessage();
        }
        assertTrue(str_contains($msg, 'not a literal IP address'), "listen host \"$h\": '$msg'");
        assertEq([], $calls, "a bind was attempted for \"$h\"");
    }
});

test('socket: an empty listen host is unset', function () {
    $calls = [];
    sk_static('listen', ['', 0, sk_binder([], $calls)]);
    assertEq(['::'], $calls);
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

test('socket: a started listener holds SO_REUSEADDR on, and IPV6_V6ONLY off when it is IPv6', function () {
    foreach ([null, '127.0.0.1'] as $host) {
        $node = Node::start(sk_cfg($host === null ? [] : ['listenHost' => $host]), 0);
        try {
            $srv = sk_server($node);
            $what = var_export($host, true);
            assertTrue(sk_opt($srv, SO_REUSEADDR) !== 0, "SO_REUSEADDR off on listener $what");
            if (str_starts_with(stream_socket_get_name($srv, false), '[')) {
                assertEq(0, sk_opt($srv, IPV6_V6ONLY, IPPROTO_IPV6), "IPV6_V6ONLY on on listener $what");
            }
        } finally {
            $node->kill();
        }
    }
});

// The node's own bind, with nothing of PHP's stream layer in it: the readback
// is the node's setsockopt or nothing, since the kernel default is off.
test('socket: the listener the node binds has SO_REUSEADDR from the node itself', function () {
    [$sock, $errno, $errstr] = sk_static('bindListener', ['127.0.0.1', 0]);
    assertTrue($sock !== false, "bind failed: $errstr ($errno)");
    assertTrue(sk_opt($sock, SO_REUSEADDR) !== 0, 'SO_REUSEADDR off');
    // Control: a socket made the same way without the set reads off.
    $plain = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
    assertEq(0, socket_get_option($plain, SOL_SOCKET, SO_REUSEADDR), 'fixture: this kernel defaults SO_REUSEADDR on');
    socket_close($plain);
    fclose($sock);
});

function sk_accept_one($node, ReflectionClass $ref)
{
    $deadline = microtime(true) + 2.0;
    while (feat_prop($node, $ref, 'conns') === [] && microtime(true) < $deadline) {
        feat_invoke($node, $ref, 'accept', []);
        usleep(10000);
    }
    $conns = feat_prop($node, $ref, 'conns');
    assertEq(1, count($conns), 'accepted');
    return array_values($conns)[0]['sock'];
}

// An accepted socket inherits SO_KEEPALIVE from its listener on Linux and the
// BSDs, so turning it on at the listener makes the accept's own clear
// observable.
test('socket: an accepted socket has TCP_NODELAY on and SO_KEEPALIVE off, even when its listener has keepalive on', function () {
    // Control: a plain accept from a listener with keepalive on shows the
    // inheritance this test depends on.
    $plain = stream_socket_server('tcp://127.0.0.1:0');
    sk_set($plain, SO_KEEPALIVE, 1);
    $pc = stream_socket_client('tcp://' . stream_socket_get_name($plain, false), $errno, $errstr, 2.0);
    $pa = stream_socket_accept($plain, 2.0);
    assertTrue(sk_opt($pa, SO_KEEPALIVE) !== 0, 'fixture: this kernel does not pass SO_KEEPALIVE to an accepted socket');
    assertEq(0, sk_opt($pa, TCP_NODELAY, SOL_TCP), 'fixture: this kernel defaults TCP_NODELAY on');
    fclose($pc);
    fclose($pa);
    fclose($plain);

    [$node, $ref] = [Node::start(sk_cfg(['listenHost' => '127.0.0.1']), 0), new ReflectionClass(Node::class)];
    try {
        sk_set(sk_server($node), SO_KEEPALIVE, 1);
        $port = sk_port(stream_socket_get_name(sk_server($node), false));
        $c = stream_socket_client("tcp://127.0.0.1:$port", $errno, $errstr, 2.0);
        $a = sk_accept_one($node, $ref);
        assertEq(0, sk_opt($a, SO_KEEPALIVE), 'SO_KEEPALIVE');
        assertTrue(sk_opt($a, TCP_NODELAY, SOL_TCP) !== 0, 'TCP_NODELAY');
        fclose($c);
    } finally {
        $node->kill();
    }
});

test('socket: dial leaves TCP_NODELAY on and SO_KEEPALIVE off', function () {
    $srv = stream_socket_server('tcp://127.0.0.1:0');
    $port = sk_port(stream_socket_get_name($srv, false));
    // Through the seam, with a socket that arrives with both the wrong way.
    $connect = function (string $addr, int $p, float $seconds) {
        $s = stream_socket_client("tcp://$addr:$p", $errno, $errstr, $seconds);
        sk_set($s, SO_KEEPALIVE, 1);
        return [$s, 0, ''];
    };
    $sock = sk_static('dial', ['127.0.0.1', $port, $connect]);
    assertEq(0, sk_opt($sock, SO_KEEPALIVE), 'SO_KEEPALIVE through the seam');
    assertTrue(sk_opt($sock, TCP_NODELAY, SOL_TCP) !== 0, 'TCP_NODELAY through the seam');
    fclose($sock);
    $sock = sk_static('dial', ['127.0.0.1', $port]);
    assertEq(0, sk_opt($sock, SO_KEEPALIVE), 'SO_KEEPALIVE through the real connect');
    assertTrue(sk_opt($sock, TCP_NODELAY, SOL_TCP) !== 0, 'TCP_NODELAY through the real connect');
    fclose($sock);
    fclose($srv);
});

// Without ext/sockets a node refuses to exist. Run in a child with no ini
// files at all (-n), which drops every shared extension.
test('socket: without ext/sockets a node refuses to start, naming the extension', function () {
    $code = 'require ' . var_export(__DIR__ . '/../src/autoload.php', true) . ';'
        . 'if (extension_loaded("sockets")) { echo "FIXTURE: sockets is compiled in"; exit(3); }'
        . 'try { Bonemesh\Node::start(["label" => "x", "mesh" => "m", "rootPublic" => "", "cert" => [], "idPrivate" => ""], 0); echo "STARTED"; }'
        . 'catch (Throwable $e) { echo get_class($e), ": ", $e->getMessage(); }';
    $p = proc_open([PHP_BINARY, '-n', '-r', $code], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    proc_close($p);
    assertTrue(str_starts_with($out, 'RuntimeException: BoneMesh requires the PHP sockets extension'), $out);
});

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

// SO_REUSEADDR and SO_KEEPALIVE, read back from the kernel (issue #19, §3.1).

// The dial deadline covers the name lookup (issue #16, §3.1).

// A connect seam that refuses every address and records what it was given.
function sk_refuser(array &$tried): callable
{
    return function (string $addr, int $port, float $seconds) use (&$tried) {
        $tried[] = [$addr, $seconds];
        return [false, 61, 'refused by the seam'];
    };
}

test('socket: a name lookup that never answers ends the dial at 5 s', function () {
    $tried = [];
    $hang = [PHP_BINARY, '-r', 'sleep(60);'];
    $t0 = microtime(true);
    $err = '';
    try {
        sk_static('dial', ['hang.invalid', 7001, sk_refuser($tried), $hang]);
    } catch (\RuntimeException $e) {
        $err = $e->getMessage();
    }
    $took = microtime(true) - $t0;
    // The precondition first: no connect was attempted.
    assertEq([], $tried, 'a connect was attempted after a lookup that never answered');
    assertTrue(str_contains($err, '5 s dial deadline'), "the dial did not fail on the deadline: '$err'");
    assertTrue($took >= 4.5 && $took <= 5.5, sprintf('the dial ended after %.2f s, not 5 s (+-10%%)', $took));
});

test('socket: a slow lookup leaves the connects only what remains of the 5 s', function () {
    $tried = [];
    $slow = [PHP_BINARY, '-r', 'sleep(1); echo "127.0.0.1\n::1\n";'];
    // Made outside the arrow function, which would capture $tried by value.
    $refuse = sk_refuser($tried);
    assertThrows(fn () => sk_static('dial', ['slow.invalid', 7001, $refuse, $slow]));
    assertEq(['::1', '127.0.0.1'], array_column($tried, 0), 'addresses tried, in the dial order');
    // At least the 1 s the lookup slept is gone from the first connect's time.
    assertTrue($tried[0][1] > 0 && $tried[0][1] <= 4.0, sprintf('the first connect was given %.2f s', $tried[0][1]));
    assertTrue($tried[1][1] <= $tried[0][1], 'the second connect was given a fresh timeout');
});

// The dial order (§3.1) depends only on the set the resolver gave: duplicates
// removed, IPv6 first, then IPv4, each ascending by address bytes, so 192.0.2.2
// comes before 192.0.2.10 where a text sort would not. The same set is in every
// port's suite, written out rather than shared.
test('socket: dial tries the spec order of the lookup\'s set, one at a time', function () {
    $tried = [];
    $given = ['192.0.2.2', '2001:db8::2', '192.0.2.10', '2001:db8::1', '192.0.2.2', '10.0.0.1', '2001:db8::1', '::1'];
    $lookup = [PHP_BINARY, '-r', 'echo ' . var_export(implode("\n", $given) . "\n", true) . ';'];
    $err = '';
    try {
        sk_static('dial', ['many.invalid', 7001, sk_refuser($tried), $lookup]);
    } catch (\RuntimeException $e) {
        $err = $e->getMessage();
    }
    assertEq(['::1', '2001:db8::1', '2001:db8::2', '10.0.0.1', '192.0.2.2', '192.0.2.10'], array_column($tried, 0));
    assertTrue(str_contains($err, '192.0.2.10: refused by the seam'), $err);
});

// The child's answer against getaddrinfo itself, asked in this process: the
// same addresses, in the same order. localhost answers with two addresses here,
// in an order neither /etc/hosts nor a sort gives on every host.
test('socket: the lookup returns getaddrinfo\'s addresses in getaddrinfo\'s order', function () {
    $want = [];
    foreach (socket_addrinfo_lookup('localhost', null, ['ai_socktype' => SOCK_STREAM]) as $ai) {
        $a = socket_addrinfo_explain($ai)['ai_addr'];
        $want[] = $a['sin6_addr'] ?? $a['sin_addr'];
    }
    fwrite(STDOUT, '  (getaddrinfo: localhost -> ' . implode(', ', $want) . ")\n");
    assertEq($want, sk_static('resolve', ['localhost', microtime(true) + 5.0]));
});

test('socket: a literal address is dialed as given and never looked up (D29)', function () {
    $never = ['/nonexistent/resolver'];
    foreach (['127.0.0.1' => '127.0.0.1', '::1' => '::1', '[::1]' => '::1'] as $host => $addr) {
        assertEq([$addr], sk_static('resolve', [$host, microtime(true) + 5.0, $never]), $host);
    }
});

test('socket: a name that does not resolve fails the dial, saying so', function () {
    $tried = [];
    $err = '';
    try {
        sk_static('dial', ['no-such-host.invalid', 7001, sk_refuser($tried)]);
    } catch (\RuntimeException $e) {
        $err = $e->getMessage();
    }
    assertEq([], $tried);
    assertTrue(str_contains($err, 'cannot resolve no-such-host.invalid'), $err);
});
