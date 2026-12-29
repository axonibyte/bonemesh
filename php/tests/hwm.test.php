<?php
// The send mark (protocol.md §7, defect D27): a link's unwritten backlog is
// bounded by refusing whole messages at the door, never by making a send wait
// (D26), and a refused message is queued whole or not at all.
//
// A stuck link here is a socketpair whose node side has been filled with raw
// bytes the peer never reads, so the socket takes nothing more and every frame
// the node hands it stays in the conn's 'out' buffer -- the backlog the mark is
// measured against. That is exactly the state the mark exists for, made
// deterministic; PHP cannot run two nodes in one process, as in
// sendlock.test.php.
//
// What these tests do NOT prove: that two real nodes under load settle at the
// mark. The cross-port interop tiers carry that.
use Bonemesh\Chunk;
use Bonemesh\Frame;
use Bonemesh\Message;
use Bonemesh\Node;
use Bonemesh\Transport;
use Bonemesh\Tunables;

/** @return array{0:Node,1:ReflectionClass} */
function hw_node(array $tun): array
{
    $node = new Node(['label' => 'self', 'mesh' => 'm', 'rootPublic' => '', 'cert' => [], 'idPrivate' => '']);
    $ref = new ReflectionClass($node);
    $p = $ref->getProperty('tun');
    $p->setValue($node, array_merge($p->getValue($node), $tun));
    return [$node, $ref];
}

// Registers an established link to $label; returns [id, nodeSide, peerSide, open].
function hw_link(Node $node, ReflectionClass $ref, string $label): array
{
    [$nodeSide, $peerSide] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
    stream_set_blocking($nodeSide, false);
    stream_set_blocking($peerSide, false);
    $keys = ['sendKey' => str_repeat("\0", 32), 'receiveKey' => str_repeat("\0", 32)];
    $now = (int) (microtime(true) * 1000);
    $conns = $ref->getProperty('conns');
    $c = $conns->getValue($node);
    $id = (int) $nodeSide;
    $c[$id] = [
        'sock' => $nodeSide, 'buf' => '', 'phase' => 'established',
        'transport' => new Transport($keys), 'peer' => $label,
        'lastInbound' => $now, 'lastData' => $now, 'th' => '',
    ];
    $conns->setValue($node, $c);
    $ref->getMethod('registerLink')->invoke($node, $id, $label, true);
    // Held for the whole run: a peer end a test does not keep would be closed
    // when it goes out of scope, and the node's writes would then fail.
    $GLOBALS['hw_peers'][] = $peerSide;
    return [$id, $nodeSide, $peerSide, new Transport($keys)];
}

// A link whose socket takes nothing more: everything handed to it is backlog.
function hw_stuck(Node $node, ReflectionClass $ref, string $label): array
{
    $l = hw_link($node, $ref, $label);
    $junk = str_repeat('z', 65536);
    while (($n = @fwrite($l[1], $junk)) !== false && $n > 0) {
    }
    return $l;
}

function hw_out(Node $node, ReflectionClass $ref, int $id): int
{
    return strlen($ref->getProperty('conns')->getValue($node)[$id]['out'] ?? '');
}

function hw_pending(Node $node, ReflectionClass $ref, string $dest): int
{
    return count($ref->getProperty('pending')->getValue($node)[$dest] ?? []);
}

function hw_call(Node $node, ReflectionClass $ref, string $method, array $args)
{
    return $ref->getMethod($method)->invokeArgs($node, $args);
}

// Puts a backlog on the link so it is over a mark of 1; returns its size.
function hw_over_the_mark(Node $node, ReflectionClass $ref, string $label, int $id): int
{
    $p = $ref->getProperty('tun');
    $p->setValue($node, array_merge($p->getValue($node), ['sendHwm' => 1]));
    hw_call($node, $ref, 'sendToLink', [$label, Message::probe(1)]);
    $b = hw_out($node, $ref, $id);
    assertTrue($b >= 1, "precondition: the link is not over the mark ($b queued)");
    return $b;
}

// A payload that splits into exactly $k segments.
function hw_multi(int $k): array
{
    $p = ['pad' => str_repeat('x', ($k - 1) * Chunk::MAX_SEGMENT_BYTES + 100)];
    $n = count(Chunk::split(str_repeat('d', 32), 'self', 'peer', 16, $p));
    assertEq($k, $n, "precondition: payload is $n segments, want $k");
    return $p;
}

// Lets the peer read everything and the node write its backlog, until empty.
function hw_unstick(Node $node, ReflectionClass $ref, int $id, $peerSide): void
{
    $until = microtime(true) + 5;
    do {
        while (($chunk = @fread($peerSide, 1 << 20)) !== false && $chunk !== '') {
        }
        hw_call($node, $ref, 'flushConn', [$id]);
    } while (hw_out($node, $ref, $id) > 0 && microtime(true) < $until);
}

// Reads frames off $peerSide until $pred matches one; null if none arrives.
function hw_read_until($peerSide, Transport $open, callable $pred): ?array
{
    $buf = '';
    $until = microtime(true) + 3;
    while (microtime(true) < $until) {
        while (($chunk = @fread($peerSide, 1 << 20)) !== false && $chunk !== '') {
            $buf .= $chunk;
        }
        while (($nl = strpos($buf, "\n")) !== false) {
            $line = substr($buf, 0, $nl + 1);
            $buf = substr($buf, $nl + 1);
            $res = Frame::classify($line, Frame::TRANSPORT_CAP);
            $m = $open->open($res['obj']);
            if ($pred($m)) {
                return $m;
            }
        }
        usleep(5000);
    }
    return null;
}

const HW_ON = ['retryMaxMs' => 100000];

// Below the mark every segment goes, even though the first one crosses it:
// admission is decided once per message, so a message is never split across
// the mark.
test('D27: below the mark the whole message goes', function () {
    [$node, $ref] = hw_node(HW_ON + ['sendHwm' => 1]);
    [$id] = hw_stuck($node, $ref, 'peer');
    $p = hw_multi(3);
    assertTrue($node->send('peer', $p), 'a send below the mark was refused');
    assertEq(0, hw_pending($node, $ref, 'peer'), 'segments went to the retry queue instead of the link');
    $b = hw_out($node, $ref, $id);
    assertTrue($b >= 2 * Chunk::MAX_SEGMENT_BYTES, "only $b bytes reached the link: the message was cut at the mark");
});

// sendMid returns the mid together with send's answer, in every case (protocol.md
// §6, 3.4.0). Until 3.4.0 it returned the mid alone, so a caller could not tell a
// message that went from one that never would. Each arm also checks the mid, which
// is what correlates a later ack, nak{expired} or nak{queue-full}.
test('3.4.0: sendMid returns the mid and send\'s answer, in every case', function () {
    [$node, $ref] = hw_node(HW_ON + ['sendHwm' => 1]);
    [$id] = hw_stuck($node, $ref, 'peer');
    [$mid, $ok] = $node->sendMid('peer', hw_multi(2));
    assertEq(32, strlen($mid), 'a mid is 32 hex characters');
    assertTrue($ok === true, 'sendMid said a message handed to the link did not go');
    assertTrue(hw_out($node, $ref, $id) > 0, 'precondition: the message did not reach the link');

    [$mid, $ok] = $node->sendMid('nowhere', ['m' => 'queued']);
    assertEq(32, strlen($mid), 'an unroutable send lost its mid, so its expiry nak cannot be correlated');
    assertTrue($ok === false, 'sendMid said a message with no route went');

    [$mid, $ok] = $node->sendMid('peer', ['blob' => str_repeat('x', Chunk::MAX_REASSEMBLY_BUFFER + 1)]);
    assertEq(32, strlen($mid), 'a mid is 32 hex characters, also for a refused message');
    assertTrue($ok === false, 'sendMid said a message over a §0 bound went');
});

// At or over the mark none of the message goes to the link, all of it waits in
// the retry queue, and the send reports false. Asserted from both sides: the
// queue holds every segment, and the link got no byte.
test('D27: over the mark the whole message waits and nothing is written', function () {
    [$node, $ref] = hw_node(HW_ON);
    [$id] = hw_stuck($node, $ref, 'peer');
    $before = hw_over_the_mark($node, $ref, 'peer', $id);
    assertTrue(!$node->send('peer', hw_multi(3)), 'a send over the mark reported it was handed to the link');
    assertEq($before, hw_out($node, $ref, $id), 'the link took bytes of a message refused at the mark');
    assertEq(3, hw_pending($node, $ref, 'peer'), 'the retry queue does not hold all 3 segments');
});

// With the mark at 0 there is no mark: 3.3.3's behaviour.
test('D27: a zero mark admits every send', function () {
    [$node, $ref] = hw_node(HW_ON);
    [$id] = hw_stuck($node, $ref, 'peer');
    hw_over_the_mark($node, $ref, 'peer', $id);
    $p = $ref->getProperty('tun');
    $p->setValue($node, array_merge($p->getValue($node), ['sendHwm' => 0]));
    assertTrue($node->send('peer', ['x' => 1]), 'a send was refused with the mark disabled');
});

// A message the retry queue cannot hold whole is refused at the door -- none of
// it is queued -- and the origin hears so at once, instead of 64 segments of it
// being kept and the rest dropped without a word.
test('D27: a message the queue cannot hold whole is refused and reported', function () {
    [$node, $ref] = hw_node(HW_ON);
    $acks = [];
    $node->onAck(function ($a) use (&$acks) { $acks[] = $a; });
    [$id] = hw_stuck($node, $ref, 'peer');
    hw_over_the_mark($node, $ref, 'peer', $id);
    for ($i = 0; $i < 63; $i++) {
        assertTrue(!$node->send('peer', ['i' => $i]), 'a single send over the mark was taken');
    }
    assertEq(63, hw_pending($node, $ref, 'peer'), 'precondition: queue does not hold 63');
    [$mid] = $node->sendMid('peer', hw_multi(2));
    assertEq(63, hw_pending($node, $ref, 'peer'), 'part of a message the queue could not hold whole was kept');
    assertEq([['nak', 'queue-full', $mid]], array_map(fn ($a) => [$a['type'], $a['reason'], $a['mid']], $acks),
        'the refusal was not reported to the ack listener');
});

// The link-dead path takes the same rule: segments that could not be handed to
// the next hop are queued as one unit, or none of them is. Here the route names
// a link whose conn is gone, so every hand-off fails.
test('D27: a link that fails during the send queues the rest as one unit', function () {
    [$node, $ref] = hw_node(HW_ON);
    $acks = [];
    $node->onAck(function ($a) use (&$acks) { $acks[] = $a; });
    [$id] = hw_link($node, $ref, 'peer');
    $conns = $ref->getProperty('conns');
    $c = $conns->getValue($node);
    unset($c[$id]);
    $conns->setValue($node, $c);
    for ($i = 0; $i < 63; $i++) {
        $node->send('peer', ['i' => $i]);
    }
    assertEq(63, hw_pending($node, $ref, 'peer'), 'precondition: queue does not hold 63');
    assertTrue(!$node->send('peer', hw_multi(2)), 'a send on a dead link reported success');
    assertEq(63, hw_pending($node, $ref, 'peer'), 'the dead-link path queued part of a message');
    assertEq(['queue-full'], array_map(fn ($a) => $a['reason'], $acks), 'the refusal was not reported');

    $ref->getProperty('pending')->setValue($node, []);
    $node->send('peer', hw_multi(3));
    assertEq(3, hw_pending($node, $ref, 'peer'), 'a 3-segment message was not queued whole on the dead-link path');
});

// A retry waits while its link is over the mark rather than adding to the
// backlog it is waiting on, and goes once the backlog is written.
test('D27: a retry waits while its link is over the mark', function () {
    [$node, $ref] = hw_node(HW_ON);
    [$id, , $peerSide] = hw_stuck($node, $ref, 'peer');
    $before = hw_over_the_mark($node, $ref, 'peer', $id);
    assertTrue(!$node->send('peer', ['x' => 1]));
    assertEq(1, hw_pending($node, $ref, 'peer'));
    $now = (int) (microtime(true) * 1000);
    hw_call($node, $ref, 'drainRetries', [$now + 10000]);
    assertEq(1, hw_pending($node, $ref, 'peer'), 'a retry was drained onto a link over the mark');
    assertEq($before, hw_out($node, $ref, $id), 'a retry wrote to a link over the mark');

    hw_unstick($node, $ref, $id, $peerSide);
    hw_call($node, $ref, 'drainRetries', [$now + 100000]);
    assertEq(0, hw_pending($node, $ref, 'peer'), 'a retry was not sent once its link was under the mark');
});

// Relayed data is held to the mark too: the relay drops the segment and tells
// the origin which onward link was backed up. Asserted from both sides: the
// onward link got nothing, and the origin got the nak.
test('D27: relayed data over the mark is dropped and naked congested', function () {
    [$node, $ref] = hw_node([]);
    [$nid] = hw_stuck($node, $ref, 'next');
    [, , $originPeer, $originOpen] = hw_link($node, $ref, 'origin');
    $before = hw_over_the_mark($node, $ref, 'next', $nid);
    $mid = str_repeat('e', 32);
    hw_call($node, $ref, 'handleData', [Message::data($mid, 'origin', 'next', 16, ['x' => 1])]);
    assertEq($before, hw_out($node, $ref, $nid), 'a relayed segment went onto a link over the mark');
    $nak = hw_read_until($originPeer, $originOpen, fn ($m) => ($m['type'] ?? '') === 'nak');
    assertNotNull($nak, 'the origin was not told its relayed message was dropped');
    assertEq(['congested', $mid, 'next'], [$nak['reason'], $nak['mid'], $nak['hop']], 'wrong nak');
});

// Below the mark a relay forwards as before (the control for the test above).
test('D27: relayed data below the mark is forwarded', function () {
    [$node, $ref] = hw_node([]);
    [$nid] = hw_stuck($node, $ref, 'next');
    hw_link($node, $ref, 'origin');
    hw_call($node, $ref, 'handleData', [Message::data(str_repeat('f', 32), 'origin', 'next', 16, ['x' => 1])]);
    assertTrue(hw_out($node, $ref, $nid) > 0, 'a relayed segment below the mark was not forwarded');
});

// Control frames bypass the mark, so a link over it still carries the acks,
// echoes and routing its peer is waiting on (D26).
test('D27: control frames bypass the mark', function () {
    [$node, $ref] = hw_node([]);
    [$id] = hw_stuck($node, $ref, 'peer');
    $before = hw_over_the_mark($node, $ref, 'peer', $id);
    hw_call($node, $ref, 'routeControl', [Message::ackTo(str_repeat('a', 32), 'self', 'peer', 16)]);
    assertTrue(hw_out($node, $ref, $id) > $before, 'an ack was held back by the send mark');
});

// The backlog falls as bytes are written, so a link that drains is admitted
// again: a mark that only ever rose would refuse a healthy link for good.
test('D27: the mark clears as the backlog is written', function () {
    [$node, $ref] = hw_node(HW_ON);
    [$id, , $peerSide] = hw_stuck($node, $ref, 'peer');
    hw_over_the_mark($node, $ref, 'peer', $id);
    assertTrue(!$node->send('peer', ['x' => 1]), 'precondition: a send over the mark was taken');
    hw_unstick($node, $ref, $id, $peerSide);
    assertEq(0, hw_out($node, $ref, $id), 'the backlog was not written');
    assertTrue($node->send('peer', ['x' => 2]), 'a drained link was refused');
});

test('D27: the send mark is read from the environment with a pinned default', function () {
    putenv('BONEMESH_SEND_HWM_BYTES');
    assertEq(1048576, Tunables::load()['sendHwm'], 'default wrong');
    putenv('BONEMESH_SEND_HWM_BYTES=4096');
    assertEq(4096, Tunables::load()['sendHwm'], 'env override ignored');
    putenv('BONEMESH_SEND_HWM_BYTES=4k');
    assertEq(1048576, Tunables::load()['sendHwm'], 'unparseable env did not fall back');
    putenv('BONEMESH_SEND_HWM_BYTES');
});
