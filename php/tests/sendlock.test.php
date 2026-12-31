<?php
// D26: a send must never wait for the peer to read.
//
// This port's one loop does all of its reading and writing. A send used to loop
// in writeAll until its whole frame was out, waiting up to 5 s for a peer that
// had stopped reading, and reading nothing meanwhile: two nodes writing to each
// other faster than the other read stalled each other, and after the 5 s a frame
// half on the wire was abandoned, which the peer can only read as a broken
// session. PHP cannot run two nodes in one process, so a socketpair end stands
// in for the peer, exactly as in transport_fault.test.php.
//
// What these tests do NOT prove: anything about memory -- the queue is unbounded
// by design, as the JS and Python ports' socket buffers always were. Nor is "a
// closed link stops reading" tested as it is in Go, Rust and Java: here a closing
// socket leaves $conns, and serve() only reads $conns, so there is nothing for a
// mutant to remove.
use Bonemesh\Frame;
use Bonemesh\Message;
use Bonemesh\Node;
use Bonemesh\Transport;

function sl_setup(): array
{
    $node = new Node(['label' => 'self', 'mesh' => 'm', 'rootPublic' => '', 'cert' => [], 'idPrivate' => '']);
    $ref = new ReflectionClass($node);
    [$nodeSide, $peerSide] = test_socket_pair();
    stream_set_blocking($nodeSide, false);
    stream_set_blocking($peerSide, false);
    $keys = ['sendKey' => str_repeat("\0", 32), 'receiveKey' => str_repeat("\0", 32)];
    $now = (int) (microtime(true) * 1000);
    $conns = $ref->getProperty('conns');
    $c = $conns->getValue($node);
    $id = (int) $nodeSide;
    $c[$id] = [
        'sock' => $nodeSide, 'buf' => '', 'phase' => 'established',
        'transport' => new Transport($keys), 'peer' => 'peer',
        'lastInbound' => $now, 'lastData' => $now, 'th' => '',
    ];
    $conns->setValue($node, $c);
    $ref->getMethod('registerLink')->invoke($node, $id, 'peer', true);
    return [$node, $ref, $id, $peerSide, new Transport($keys), new Transport($keys)];
}

// Sends padded probes through the real sendToLink: at least $min, and until the
// socket has backed up and frames sit in the node's own queue, then $extra more.
// A Unix socketpair backs up within the first 50; loopback TCP (the pair PHP
// makes on Windows) can absorb megabytes first, so a fixed count would leave
// nothing queued there and the tests below would prove nothing.
// Returns [all true?, the longest single send in seconds, frames sent].
function sl_flood(object $node, ReflectionClass $ref, int $id, int $min = 50, int $extra = 10): array
{
    $send = $ref->getMethod('sendToLink');
    $pad = str_repeat('y', 20000);
    $ok = true;
    $longest = 0.0;
    $more = null;
    for ($n = 0; $n < 5000; ) {
        $t = microtime(true);
        $ok = $send->invoke($node, 'peer', ['type' => 'probe', 'token' => $n, 'pad' => $pad]) && $ok;
        $longest = max($longest, microtime(true) - $t);
        $n++;
        if ($more === null && sl_queued($node, $ref, $id) > 0) {
            $more = $extra;
        }
        if ($n >= $min && $more !== null && $more-- <= 0) {
            break;
        }
    }
    return [$ok, $longest, $n];
}

function sl_queued(object $node, ReflectionClass $ref, int $id): int
{
    $c = $ref->getProperty('conns')->getValue($node);
    $closing = $ref->getProperty('closing')->getValue($node);
    return strlen($c[$id]['out'] ?? '') + strlen($closing[$id]['out'] ?? '');
}

// Reads whatever has arrived, appending opened inner messages to $got.
function sl_drain($peerSide, Transport $open, string &$buf, array &$got): bool
{
    // fread hands back at most one 8 KB chunk per call: read until it is empty.
    while (($chunk = @fread($peerSide, 1 << 20)) !== false && $chunk !== '') {
        $buf .= $chunk;
    }
    $open_ = !feof($peerSide);
    while (($nl = strpos($buf, "\n")) !== false) {
        $line = substr($buf, 0, $nl + 1);
        $buf = substr($buf, $nl + 1);
        $res = Frame::classify($line, Frame::TRANSPORT_CAP);
        if (isset($res['reason'])) {
            throw new RuntimeException('a torn frame reached the peer: ' . $res['reason']);
        }
        $got[] = $open->open($res['obj']);
    }
    return $open_;
}

test('a send never waits for a peer that is not reading, and the node keeps reading', function () {
    [$node, $ref, $id, $peerSide, $open, $seal] = sl_setup();
    $delivered = [];
    $node->onMessage(function ($p) use (&$delivered) { $delivered[] = $p; });

    // The flood backs the socket up, so the old writeAll waited its 5 s on the
    // first frame that did not fit -- and returned false with that frame half
    // written. Each send is timed on its own, as the flood's length depends on the
    // transport's buffering.
    [$ok, $longest, $sent] = sl_flood($node, $ref, $id);
    assertTrue($ok, 'a send to a live but slow peer was refused');
    assertTrue($longest < 1.0, sprintf('a send blocked for %.1f s on a peer that was not reading', $longest));
    assertTrue(sl_queued($node, $ref, $id) > 0, 'nothing was left queued; the test proves nothing');

    // While its own sends are still queued, the node must go on reading.
    $data = Message::data(str_repeat('a', 32), 'peer', 'self', 8, ['hello' => 1]);
    fwrite($peerSide, Frame::encode($seal->seal($data)));
    $node->serve(0.5);
    assertEq([['hello' => 1]], $delivered, 'the node stopped reading while its sends were queued');

    // And every queued frame reaches the peer whole and in order.
    $buf = '';
    $got = [];
    $until = microtime(true) + 10;
    while (count(array_filter($got, fn ($m) => isset($m['pad']))) < $sent && microtime(true) < $until) {
        sl_drain($peerSide, $open, $buf, $got);
        $node->serve(0.05);
    }
    $tokens = array_values(array_map(fn ($m) => $m['token'], array_filter($got, fn ($m) => isset($m['pad']))));
    assertEq(range(0, $sent - 1), $tokens, 'queued frames lost, torn or reordered');
});

test('a close delivers what is queued first, then closes', function () {
    [$node, $ref, $id, $peerSide, $open] = sl_setup();
    [, , $sent] = sl_flood($node, $ref, $id);
    $ref->getMethod('sendToLink')->invoke($node, 'peer', Message::bye('idle'));
    assertTrue(sl_queued($node, $ref, $id) > 0, 'nothing was still queued at close; the test proves nothing');
    $ref->getMethod('closeConn')->invoke($node, $id);
    assertTrue(!$ref->getMethod('sendToLink')->invoke($node, 'peer', Message::probe(-1)), 'a send after close was accepted');

    $buf = '';
    $got = [];
    // Drive the flush directly between reads: serve() would sit in its 200 ms
    // select each time the socketpair filled, and the test would race the flush
    // deadline it is not testing.
    $flush = $ref->getMethod('flushClosing');
    $until = microtime(true) + 4;
    while (sl_drain($peerSide, $open, $buf, $got) && microtime(true) < $until) {
        $flush->invoke($node, 0.0);
        usleep(1000);
    }
    assertTrue(feof($peerSide), 'the socket was not closed after the flush');
    $tokens = array_values(array_map(fn ($m) => $m['token'], array_filter($got, fn ($m) => isset($m['pad']))));
    assertEq(range(0, $sent - 1), $tokens, 'queued frames lost or reordered');
    $last = end($got);
    assertEq(['bye', 'idle'], [$last['type'] ?? null, $last['reason'] ?? null], 'the bye was not delivered last');
});

test('a close gives up on a peer that never reads', function () {
    // The peer end is held but never read (dropping it would close it, and the
    // flush would then end at once for the wrong reason).
    [$node, $ref, $id, $peerSide] = sl_setup();
    sl_flood($node, $ref, $id);
    assertTrue(sl_queued($node, $ref, $id) > 0, 'nothing was queued at close; the test proves nothing');
    $start = microtime(true);
    $ref->getMethod('closeConn')->invoke($node, $id);
    while ($ref->getProperty('closing')->getValue($node) !== [] && microtime(true) - $start < 8) {
        $node->serve(0.2);
    }
    $took = microtime(true) - $start;
    assertTrue($ref->getProperty('closing')->getValue($node) === [], sprintf('still flushing %.1f s after close', $took));
    assertTrue($took >= 4.5, sprintf('gave up after %.1f s, before the deadline', $took));
    assertTrue(is_resource($peerSide), 'the peer end was not held');
});

test('kill delivers what is queued, the shutdown bye last', function () {
    // Nothing runs serve() after kill(), so kill itself must flush. A reader in a
    // child process drains the far end while kill() is flushing, copying every
    // byte to a file -- in one process nothing could read during kill(), and the
    // flush could only end at its deadline.
    $dir = sys_get_temp_dir() . '/bm-sl-' . getmypid() . '-' . bin2hex(random_bytes(4));
    mkdir($dir);
    $path = "$dir/s";
    // PHP on Windows has no unix:// transport, so there the child connects over
    // loopback TCP instead.
    if (PHP_OS_FAMILY === 'Windows') {
        $server = stream_socket_server('tcp://127.0.0.1:0');
        $addr = 'tcp://' . stream_socket_get_name($server, false);
    } else {
        $server = stream_socket_server("unix://$path");
        $addr = "unix://$path";
    }
    $child = proc_open(
        // The address and path are embedded with var_export: a Windows temp path
        // in a double-quoted literal would read the \r of C:\users\root as a
        // carriage return.
        [PHP_BINARY, '-r', '$s = stream_socket_client(' . var_export($addr, true) . '); $f = fopen(' . var_export("$dir/out", true) . ', "w"); usleep(300000); stream_copy_to_stream($s, $f);'],
        [], $pipes
    );
    $sock = stream_socket_accept($server, 5);
    stream_set_blocking($sock, false);

    $node = new Node(['label' => 'self', 'mesh' => 'm', 'rootPublic' => '', 'cert' => [], 'idPrivate' => '']);
    $ref = new ReflectionClass($node);
    $keys = ['sendKey' => str_repeat("\0", 32), 'receiveKey' => str_repeat("\0", 32)];
    $now = (int) (microtime(true) * 1000);
    $c = $ref->getProperty('conns')->getValue($node);
    $id = (int) $sock;
    $c[$id] = ['sock' => $sock, 'buf' => '', 'phase' => 'established', 'transport' => new Transport($keys),
        'peer' => 'peer', 'lastInbound' => $now, 'lastData' => $now, 'th' => ''];
    $ref->getProperty('conns')->setValue($node, $c);
    $ref->getMethod('registerLink')->invoke($node, $id, 'peer', true);

    [, , $sent] = sl_flood($node, $ref, $id); // the child sleeps first, so this backs up
    assertTrue(sl_queued($node, $ref, $id) > 0, 'nothing was queued at kill; the test proves nothing');
    $node->kill();
    $deadline = microtime(true) + 10;
    while (proc_get_status($child)['running'] && microtime(true) < $deadline) {
        usleep(20000);
    }
    proc_close($child);

    $open = new Transport($keys);
    $got = [];
    foreach (explode("\n", rtrim((string) file_get_contents("$dir/out"), "\n")) as $line) {
        $res = Frame::classify($line . "\n", Frame::TRANSPORT_CAP);
        assertTrue(!isset($res['reason']), 'a torn frame reached the peer');
        $got[] = $open->open($res['obj']);
    }
    @unlink("$dir/out");
    @unlink($path);
    @rmdir($dir);
    $tokens = array_values(array_map(fn ($m) => $m['token'], array_filter($got, fn ($m) => isset($m['pad']))));
    assertEq(range(0, $sent - 1), $tokens, 'queued frames lost or reordered at kill');
    $last = end($got);
    assertEq(['bye', 'shutdown'], [$last['type'] ?? null, $last['reason'] ?? null], 'the shutdown bye was not delivered last');
});
