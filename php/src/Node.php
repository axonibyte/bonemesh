<?php
namespace Bonemesh;

// A BoneMesh v3 mesh node (protocol.md §3, §5) over TCP: one authenticated,
// encrypted session per neighbor. It routes — distance-vector discovery over a
// 1 s heartbeat (probe/echo for link latency, disco for route advertisement
// with poisoned reverse), relays data toward a next hop with TTL, and delivers
// payloads addressed to itself, deduping by message id. Wire-compatible with
// the Java, Elixir, Rust, Go, and JS implementations.
//
// PHP is synchronous, so incoming connections are driven by a stream_select
// loop (serve); the initiator side completes its handshake with blocking reads
// in connect(). Either way a connection runs one frame at a time, so there is no
// shared-state race to guard.
final class Node
{
    /** @var resource|null */
    private $server = null;
    /** @var array<int, array> keyed by socket resource id */
    private array $conns = [];
    /** @var array<string, int> lowercase label -> socket id */
    private array $links = [];
    /**
     * Links already let go of whose queued frames are still being delivered (D26):
     * socket id -> ['sock' => resource, 'out' => string, 'deadline' => float].
     */
    private array $closing = [];
    /** @var callable[] */
    private array $listeners = [];
    /** @var callable[] invoked with each ack/nak addressed to this node */
    private array $ackListeners = [];
    /** @var array<string, array<int, array>> lowercase dest -> pending retries (F2) */
    private array $pending = [];
    private RoutingTable $table;
    private Dedup $dedup;
    private Reassembler $reassembler;
    private array $tun;
    private float $lastHeartbeat = 0.0;

    public function __construct(private array $cfg)
    {
        self::requireSockets();
        $this->table = new RoutingTable($cfg['label']);
        $this->dedup = new Dedup(4096);
        $this->reassembler = new Reassembler();
        $this->tun = Tunables::load();
    }

    // A snapshot of learned destinations to their next hop.
    public function routeTable(): array
    {
        return $this->table->routeTable();
    }

    // Sends an application payload to every reachable label except this node's own
    // (protocol.md section 6).
    //
    // Targets are every peer with a live session plus every destination with a next
    // hop, compared case-insensitively so one peer is never targeted twice. This is
    // not a message type: each destination gets its own ordinary data send with its
    // own message id, which dedup and ack correlation both require -- a shared id
    // would have the first relay suppress every other copy, and an ack names only an
    // id.
    //
    // Excluding this node's own label is the D5 fix, and so is including direct
    // session peers: the v2 implementation iterated indirect routes only and could
    // list itself among them.
    //
    // Returns how many destinations the message was handed to a next hop for.
    public function broadcast($payload): int
    {
        $targets = [];
        foreach (array_keys($this->links) as $label) {
            $targets[strtolower((string) $label)] = true;
        }
        foreach (array_keys($this->table->routeTable()) as $dest) {
            $targets[strtolower((string) $dest)] = true;
        }
        // Defence in depth, and honestly labelled: learnRoute's first guard already
        // makes a route to ourselves impossible, and a session peer's label comes from
        // its certificate, so this line's condition cannot be reached from either
        // source. Kept because D5 was exactly this bug and the guard it duplicates
        // lives in another class -- but no broadcast test can distinguish it. What pins
        // D5 is routing's "no route is ever installed to ourselves", which IS
        // mutation-caught.
        unset($targets[strtolower($this->cfg['label'])]);

        $handed = 0;
        foreach (array_keys($targets) as $to) {
            if ($this->send($to, $payload)) {
                $handed++;
            }
        }
        return $handed;
    }

    // Starts a node listening on $port (protocol.md §3.1). $cfg['listenHost'] is
    // the address to bind; unset means `::` with IPV6_V6ONLY cleared, so one
    // socket takes IPv6 and IPv4 (v4-mapped) peers alike. Only when it is unset
    // and the host has no IPv6 does the node bind 0.0.0.0 instead; an address the
    // caller set is bound as given or the start fails. It must be a literal IP
    // address: a name is refused, never resolved. The empty string means unset.
    public static function start(array $cfg, int $port): self
    {
        $node = new self($cfg);
        $server = self::listen($cfg['listenHost'] ?? null, $port, [self::class, 'bindListener']);
        stream_set_blocking($server, false);
        $node->server = $server;
        return $node;
    }

    // §3.1's fixed socket behavior. Every value is set explicitly rather than
    // inherited from PHP's defaults (backlog 32, V6ONLY left to the OS, which on
    // FreeBSD is on), so a peer cannot tell this node's language from its sockets.
    private const LISTEN_BACKLOG = 65535;
    private const DIAL_TIMEOUT_S = 5.0;

    // ext/sockets is required (issue #19). PHP's stream layer can set neither
    // SO_REUSEADDR before bind nor SO_KEEPALIVE, cannot read any option back, and
    // cannot bound a name lookup (issue #16); ext/sockets does all three. A node
    // refuses to start or dial without it rather than fall back to whatever PHP's
    // and the kernel's defaults happen to be.
    private static function requireSockets(): void
    {
        if (!extension_loaded('sockets')) {
            throw new \RuntimeException('BoneMesh requires the PHP sockets extension (ext-sockets): FreeBSD pkg install php85-sockets, official images docker-php-ext-install sockets');
        }
    }

    // The listen decision, with the bind itself behind $bind (host, port) ->
    // [resource|false, errno, errstr] so the fallback rule is testable without a
    // host that lacks IPv6.
    /** @return resource */
    private static function listen(?string $host, int $port, callable $bind)
    {
        if ($host === '') {
            $host = null; // the empty string means unset, as in every port
        }
        if ($host !== null) {
            self::listenAddress($host); // refused before any socket is made
        }
        $tried = $host ?? '::';
        [$sock, $errno, $errstr] = $bind($tried, $port);
        if ($sock === false && $host === null && self::lacksIpv6((int) $errno)) {
            $tried = '0.0.0.0';
            [$sock, $errno, $errstr] = $bind($tried, $port);
        }
        if ($sock === false) {
            throw new \RuntimeException("listen failed on $tried port $port: $errstr ($errno)");
        }
        return $sock;
    }

    // Reads a listen host per protocol.md §3.1: a literal IPv4 or IPv6 address,
    // never a name, with no brackets, no zone and not IPv4-mapped. parseIp never
    // resolves, and refuses brackets, zones, spaces, shorthand IPv4 (127.1) and
    // leading zeros; a mapped address (::ffff:a.b.c.d, ten zero bytes then ff ff)
    // is refused here. Returns the packed address, or throws.
    private static function listenAddress(string $host): string
    {
        $packed = self::parseIp($host);
        if ($packed === null || (strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff"))) {
            throw new \InvalidArgumentException(
                "listen host \"$host\" is not a literal IP address (protocol.md 3.1: a listen host is never resolved)"
            );
        }
        return $packed;
    }

    // A literal IP address as its packed bytes (4 for IPv4, 16 for IPv6), or
    // null for anything else. Pure PHP, NOT inet_pton: a PHP built without IPv6
    // support (HAVE_IPV6 undefined, as on the FreeBSD CI runner) has an inet_pton
    // that refuses every IPv6 literal, and §3.1 must still read `::` as one
    // there. IPv4 is exactly four decimal parts, each 0-255 with no leading
    // zero. IPv6 is RFC 4291 §2.2 text: eight groups of one to four hex digits,
    // or fewer around a single `::`, the last 32 bits optionally written as
    // such an IPv4 address. No brackets, zone or space is part of either.
    private static function parseIp(string $s): ?string
    {
        $v4 = static function (string $t): ?string {
            $parts = explode('.', $t);
            if (count($parts) !== 4) {
                return null;
            }
            $out = '';
            foreach ($parts as $p) {
                if (preg_match('/^(0|[1-9][0-9]{0,2})$/D', $p) !== 1 || (int) $p > 255) {
                    return null;
                }
                $out .= chr((int) $p);
            }
            return $out;
        };
        if (!str_contains($s, ':')) {
            return $v4($s);
        }
        if (preg_match('/^[0-9A-Fa-f:.]+$/D', $s) !== 1) {
            return null;
        }
        // Split at the first `::`. A second `::`, or `:::`, leaves an empty
        // group on one side, which the group check below refuses.
        $split = static fn (string $side): array => $side === '' ? [] : explode(':', $side);
        if (str_contains($s, '::')) {
            [$l, $r] = explode('::', $s, 2);
            [$left, $right] = [$split($l), $split($r)];
        } else {
            [$left, $right] = [explode(':', $s), null];
        }
        // Only the very last group may be an IPv4 address: the last of the
        // right side, or of the whole address when there is no `::`.
        $tail = '';
        $last = $right === null ? $left : $right;
        if ($last !== [] && str_contains(end($last), '.')) {
            $tail = $v4(array_pop($last));
            if ($tail === null) {
                return null;
            }
            if ($right === null) {
                $left = $last;
            } else {
                $right = $last;
            }
        }
        $hex = static function (array $groups): ?string {
            $out = '';
            foreach ($groups as $g) {
                if (preg_match('/^[0-9A-Fa-f]{1,4}$/D', $g) !== 1) {
                    return null;
                }
                $out .= pack('n', hexdec($g));
            }
            return $out;
        };
        $lb = $hex($left);
        $rb = $right === null ? '' : $hex($right);
        if ($lb === null || $rb === null) {
            return null;
        }
        $have = strlen($lb) + strlen($rb) + strlen($tail);
        if ($right === null) {
            return $have === 16 ? $lb . $tail : null;
        }
        // `::` stands for one or more zero groups.
        return $have <= 14 ? $lb . str_repeat("\0", 16 - $have) . $rb . $tail : null;
    }

    // Whether this PHP can make an IPv6 socket: one built without IPv6 support
    // defines no AF_INET6. $ipv6Build overrides it, for the tests of the
    // no-IPv6 path on a PHP that has IPv6.
    private static ?bool $ipv6Build = null;

    private static function ipv6Build(): bool
    {
        return self::$ipv6Build ?? defined('AF_INET6');
    }

    // Whether a failed bind of `::` means the host has no IPv6: EAFNOSUPPORT,
    // EADDRNOTAVAIL or EPROTONOSUPPORT (a FreeBSD jail without ip6 returns the
    // last from socket(AF_INET6)), and no other errno.
    private static function lacksIpv6(int $errno): bool
    {
        return in_array($errno, [SOCKET_EAFNOSUPPORT, SOCKET_EADDRNOTAVAIL, SOCKET_EPROTONOSUPPORT], true);
    }

    // Binds and listens with every §3.1 option set by the node itself, through
    // ext/sockets, before the bind: SO_REUSEADDR on, IPV6_V6ONLY off on an IPv6
    // socket, the backlog. The listener is then handed to the stream layer, which
    // accepts and reads it as before. The host is a literal (listenAddress has
    // refused anything else): one containing ':' is IPv6, any other IPv4.
    //
    // $hasV6 is whether this PHP can make an IPv6 socket at all: one built
    // without IPv6 support defines no AF_INET6 (the FreeBSD CI runner's), which
    // reads as EAFNOSUPPORT so an unset host falls back to 0.0.0.0.
    private static function bindListener(string $host, int $port, ?bool $hasV6 = null): array
    {
        self::requireSockets();
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            $host = substr($host, 1, -1);
        }
        $v6 = str_contains($host, ':');
        if ($v6 && !($hasV6 ?? self::ipv6Build())) {
            return [false, SOCKET_EAFNOSUPPORT, 'this PHP was built without IPv6 support'];
        }
        $s = @socket_create($v6 ? constant('AF_INET6') : AF_INET, SOCK_STREAM, SOL_TCP);
        if ($s === false) {
            $e = socket_last_error();
            return [false, $e, socket_strerror($e)];
        }
        $ok = @socket_set_option($s, SOL_SOCKET, SO_REUSEADDR, 1)
            && (!$v6 || @socket_set_option($s, IPPROTO_IPV6, IPV6_V6ONLY, 0))
            && @socket_bind($s, $host, $port)
            && @socket_listen($s, self::LISTEN_BACKLOG);
        if (!$ok) {
            $e = socket_last_error($s);
            socket_close($s);
            return [false, $e, socket_strerror($e)];
        }
        return [socket_export_stream($s), 0, ''];
    }

    // An accepted or dialed socket: TCP_NODELAY on and SO_KEEPALIVE off (§3.1).
    // SO_REUSEADDR is a listener option, set before its bind, as in every other
    // port.
    /** @param resource $sock */
    private static function setConnOptions($sock): void
    {
        $s = @socket_import_stream($sock);
        if ($s === false) {
            throw new \RuntimeException('socket_import_stream failed: ' . socket_strerror(socket_last_error()));
        }
        foreach ([[SOL_TCP, TCP_NODELAY, 1, 'TCP_NODELAY'], [SOL_SOCKET, SO_KEEPALIVE, 0, 'SO_KEEPALIVE']] as [$level, $opt, $value, $name]) {
            if (!@socket_set_option($s, $level, $opt, $value)) {
                throw new \RuntimeException("setting $name failed: " . socket_strerror(socket_last_error($s)));
            }
        }
    }

    // tcp://host:port, with an IPv6 literal bracketed (given bare or already in
    // brackets), as PHP's address parser requires.
    private static function tcpAddress(string $host, int $port): string
    {
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            $host = substr($host, 1, -1);
        }
        if (str_contains($host, ':')) {
            $host = "[$host]";
        }
        return "tcp://$host:$port";
    }

    // Dials a peer (§3.1): resolve, then try each address in the dial order
    // (dialOrder), one at a time, all under ONE 5 s deadline that covers the lookup
    // too (issue #16). Each attempt gets what remains of it.
    //
    // $connect (address, port, seconds) -> [resource|false, errno, errstr] is the
    // connect itself and $resolver the lookup's command, both seams, so a test can
    // hand dial a socket whose options it chose, record the order it tries
    // addresses in, or give it a lookup that never answers.
    /** @return resource */
    private static function dial(string $host, int $port, ?callable $connect = null, ?array $resolver = null)
    {
        self::requireSockets();
        $deadline = microtime(true) + self::DIAL_TIMEOUT_S;
        $tried = [];
        foreach (self::dialOrder(self::resolve($host, $deadline, $resolver)) as $addr) {
            $left = $deadline - microtime(true);
            if ($left <= 0) {
                $tried[] = "$addr: the 5 s dial deadline passed";
                break;
            }
            if (str_contains($addr, ':') && !self::ipv6Build()) {
                // Not an attempt: this PHP cannot make the socket at all.
                $tried[] = "$addr: this PHP was built without IPv6 support";
                continue;
            }
            [$sock, $errno, $errstr] = ($connect ?? [self::class, 'connectStream'])($addr, $port, $left);
            if ($sock === false) {
                $tried[] = "$addr: $errstr ($errno)";
                continue;
            }
            try {
                self::setConnOptions($sock);
            } catch (\Throwable $e) {
                fclose($sock);
                throw $e;
            }
            return $sock;
        }
        throw new \RuntimeException("connect failed to $host port $port: " . implode('; ', $tried));
    }

    // The §3.1 dial order, computed from the set alone: duplicates removed, IPv6
    // first, then IPv4, each group ascending by address bytes. The resolver's own
    // order is not used (it follows host policy, and not every runtime can
    // obtain it), so every port dials alike. Addresses differing only in zone
    // keep their relative order (usort is stable since PHP 8.0).
    /** @param list<string> $addrs @return list<string> */
    private static function dialOrder(array $addrs): array
    {
        $out = array_values(array_unique($addrs));
        $key = static function (string $a): string {
            $packed = (string) self::parseIp(explode('%', $a, 2)[0]);
            return (strlen($packed) === 4 ? '1' : '0') . $packed;
        };
        usort($out, static fn (string $x, string $y): int => strcmp($key($x), $key($y)));
        return $out;
    }

    private static function connectStream(string $addr, int $port, float $seconds): array
    {
        $sock = @stream_socket_client(self::tcpAddress($addr, $port), $errno, $errstr, $seconds, STREAM_CLIENT_CONNECT);
        return [$sock, $errno, $errstr];
    }

    // The lookup a child runs: getaddrinfo through ext/sockets, one address per
    // line, in the order getaddrinfo returned them. A PHP built without IPv6
    // support explains an IPv6 answer with no address at all (ext/sockets
    // decodes AF_INET6 only under HAVE_IPV6), so such answers are left out: that
    // PHP could not dial them either.
    private const RESOLVER = <<<'PHP'
        $r = @socket_addrinfo_lookup($argv[1], null, ['ai_socktype' => SOCK_STREAM]);
        if (!is_array($r) || $r === []) { fwrite(STDERR, "cannot resolve {$argv[1]}\n"); exit(1); }
        foreach ($r as $ai) { $a = socket_addrinfo_explain($ai)['ai_addr']; $x = $a['sin6_addr'] ?? $a['sin_addr'] ?? null; if ($x !== null) { echo $x, "\n"; } }
        PHP;

    // A host's addresses, in getaddrinfo's order, or a failure by $deadline.
    // getaddrinfo blocks and PHP cannot interrupt it, so the lookup runs in a
    // child process that is killed at the deadline. A literal address is used as
    // given and never reaches a resolver (D29).
    /** @return list<string> */
    private static function resolve(string $host, float $deadline, ?array $resolver = null): array
    {
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            $host = substr($host, 1, -1);
        }
        if (self::parseIp($host) !== null) {
            return [$host];
        }
        $cmd = $resolver ?? [PHP_BINARY, '-r', self::RESOLVER, '--', $host];
        $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($proc)) {
            throw new \RuntimeException("connect failed to $host: the resolver could not be started");
        }
        fclose($pipes[0]);
        $open = [1 => $pipes[1], 2 => $pipes[2]];
        $got = [1 => '', 2 => ''];
        foreach ($open as $p) {
            stream_set_blocking($p, false);
        }
        $kill = function (string $why) use ($proc, &$open, $host): never {
            proc_terminate($proc, 9);
            foreach ($open as $p) {
                fclose($p);
            }
            proc_close($proc);
            throw new \RuntimeException("connect failed to $host: $why");
        };
        // Until the child closes both pipes and exits. stream_select waits on
        // the pipes where the OS allows it; on Windows it refuses pipes, so the
        // short timeout makes the loop a poll there.
        while (true) {
            $left = $deadline - microtime(true);
            if ($left <= 0) {
                $kill('resolving it took longer than the 5 s dial deadline');
            }
            if ($open !== []) {
                $r = array_values($open);
                $w = $e = null;
                $wait = min($left, 0.05);
                @stream_select($r, $w, $e, 0, (int) ($wait * 1e6));
                foreach ($open as $i => $p) {
                    $chunk = fread($p, 8192);
                    if ($chunk !== false && $chunk !== '') {
                        $got[$i] .= $chunk;
                    } elseif (feof($p)) {
                        fclose($p);
                        unset($open[$i]);
                    }
                }
                continue;
            }
            $st = proc_get_status($proc);
            if (!$st['running']) {
                proc_close($proc);
                break;
            }
            usleep((int) (min($left, 0.01) * 1e6));
        }
        $addrs = array_values(array_filter(array_map('trim', explode("\n", $got[1])), fn ($a) => self::parseIp(explode('%', $a, 2)[0]) !== null));
        if ($st['exitcode'] !== 0 || $addrs === []) {
            throw new \RuntimeException("connect failed to $host: " . (trim($got[2]) !== '' ? trim($got[2]) : 'the lookup returned no address'));
        }
        return $addrs;
    }

    public function port(): int
    {
        $name = stream_socket_get_name($this->server, false);
        return (int) substr($name, strrpos($name, ':') + 1);
    }

    public function onMessage(callable $cb): void
    {
        $this->listeners[] = $cb;
    }

    public function connect(string $host, int $port): string
    {
        $sock = self::dial($host, $port);
        $hs = Handshake::initiator($this->cfg['mesh'], $this->cfg['rootPublic'], self::now(), $this->cfg['cert'], $this->cfg['idPrivate']);
        self::writeAll($sock, $hs->writeMessage1());
        $m2 = self::readFrameBlocking($sock, Frame::HANDSHAKE_CAP);
        self::writeAll($sock, $hs->readMessage2WriteMessage3($m2));
        $sess = $hs->session();
        $peer = $sess['peerCert']['label'];
        stream_set_blocking($sock, false);
        $id = (int) $sock;
        $this->conns[$id] = ['sock' => $sock, 'buf' => '', 'phase' => 'established', 'transport' => new Transport($sess), 'peer' => $peer, 'th' => substr(bin2hex($sess['h']), 0, 16)];
        $this->registerLink($id, $peer, true);
        if (isset($this->conns[$id])) {
            $this->writeKeylog(0, true, $sess);
        }
        return $peer;
    }

    // Records a newly-established link (protocol.md §3): stamps who initiated
    // the connection and the liveness/idle clocks, applies the simultaneous-dial
    // tiebreak, and seeds the neighbor as routable.
    //
    // On a collision with an existing link for the same peer: if both were
    // initiated by the same side it is a reconnect (last writer wins, displacing
    // the old); if by opposite sides it is a genuine dial collision, and both
    // ends deterministically keep the session initiated by the
    // lexicographically-lower label so the pair converges on one session — the
    // loser is closed. Closing the displaced/losing conn is safe because
    // closeConn withdraws routes only when the links entry still points at the
    // closing id, so it cannot clobber the surviving link.
    private function registerLink(int $id, string $peer, bool $initiator): void
    {
        $now = self::nowMs();
        $this->conns[$id]['initiator'] = $initiator;
        $this->conns[$id]['establishedAt'] = $now;
        $this->conns[$id]['lastInbound'] = $now;
        $this->conns[$id]['lastData'] = $now;

        $key = strtolower($peer);
        $prev = $this->links[$key] ?? null;
        $keepNew = true;
        if ($prev !== null && $prev !== $id && isset($this->conns[$prev])
            && ($this->conns[$prev]['initiator'] ?? null) !== $initiator) {
            $selfWins = strtolower($this->cfg['label']) < $key;
            $keepNew = ($initiator === $selfWins);
        }

        if (!$keepNew) {
            // This new link lost the tiebreak; drop it and keep the existing one.
            @fclose($this->conns[$id]['sock']);
            unset($this->conns[$id]);
            return;
        }

        $this->links[$key] = $id;
        if ($prev !== null && $prev !== $id && isset($this->conns[$prev])) {
            @fclose($this->conns[$prev]['sock']);
            unset($this->conns[$prev]);
        }
        $this->table->observeNeighbor($peer, 1); // optimistic seed
    }

    // Routes an application payload toward any reachable destination. Returns
    // true if the message was handed to a next hop this instant; otherwise it is
    // queued for bounded retry (F2) when retry is enabled. With retry disabled
    // (BONEMESH_RETRY_MAX_MS=0) there is no queue, so false is the whole answer:
    // no nak and no later delivery follow it -- neither "queue-full" nor
    // "expired" is ever synthesized for that message.
    public function send(string $to, $payload): bool
    {
        [, $ok] = $this->sendInternal($to, $payload);
        return $ok;
    }

    // send that also returns the message id, so one call both correlates the
    // ack/nak delivered to an onAck listener and says whether the message went
    // (protocol.md §6, 3.4.0). Returns [mid, ok], where ok is send's answer, in
    // every case: handed on, queued for retry, refused, or over a §0 bound. The
    // flag matters most with retry disabled, where a message that did not go gets
    // no nak naming this mid. Until 3.4.0 this returned the mid alone.
    /** @return array{0:string,1:bool} the mid and whether it was handed to a next hop now */
    public function sendMid(string $to, $payload): array
    {
        return $this->sendInternal($to, $payload);
    }

    /** @return array{0:string,1:bool} the mid and whether it was handed to a next hop now */
    private function sendInternal(string $to, $payload): array
    {
        $mid = Message::newMid();
        try {
            $segments = Chunk::split($mid, $this->cfg['label'], $to, Message::DEFAULT_TTL, $payload);
        } catch (\InvalidArgumentException $e) {
            // Over a §0 bound, so no conforming destination would reassemble it. §6.1
            // requires the caller be told locally instead of the mesh carrying a
            // message that cannot arrive.
            return [$mid, false];
        }
        // The send mark (protocol.md §7, D27) is decided once per MESSAGE, before
        // any segment is sealed: while the next hop's link already holds the mark's
        // worth of unwritten bytes, none of the message goes to it -- the whole
        // message waits in the retry queue instead (or, with no room for all of
        // it, nothing is queued and the origin is told) -- and the send reports
        // false. A send never waits, and a message is never split across the mark:
        // below it the whole message goes, so a link runs over the mark by at most
        // one message.
        $nh = $this->table->nextHop($to);
        if ($nh === null || $this->overMark($nh)) {
            $this->enqueueRetryAll($to, $segments);
            return [$mid, false];
        }
        // A link that dies part-way through still takes the rest as one unit:
        // every segment that did not go is queued together, or none is (D27).
        $failed = [];
        foreach ($segments as $msg) {
            if (!$this->sendToLink($nh, $msg)) {
                $failed[] = $msg;
            }
        }
        if ($failed !== []) {
            $this->enqueueRetryAll($to, $failed);
            return [$mid, false];
        }
        return [$mid, true];
    }

    // Whether the link to $label holds the send mark's worth of unwritten bytes
    // (D27): what is still in its conn's 'out' buffer. No mark (0) and no link
    // are both "not over".
    private function overMark(string $label): bool
    {
        $hwm = (int) ($this->tun['sendHwm'] ?? 0);
        if ($hwm <= 0) {
            return false;
        }
        $id = $this->links[strtolower($label)] ?? null;
        if ($id === null || !isset($this->conns[$id])) {
            return false;
        }
        return strlen($this->conns[$id]['out'] ?? '') >= $hwm;
    }

    // The retry queue's bound per destination, counted in segments.
    private const RETRY_QUEUE_MAX = 64;

    // Queues one origin data message (a single segment) for retry, under the
    // same all-or-nothing rule as enqueueRetryAll.
    private function enqueueRetry(array $inner): void
    {
        $this->enqueueRetryAll((string) ($inner['to'] ?? ''), [$inner]);
    }

    // Queues every segment of one message for retry, or none of them: a message
    // the queue cannot hold whole is refused at the door rather than kept in
    // part, which the receiver could not tell from one still arriving (D27). A
    // refusal is not silent: the ack listeners get a synthesized
    // nak{reason:"queue-full"} (never on the wire), as they get "expired" when a
    // queued message runs out of lifetime. A no-op when retry is disabled
    // (retryMaxMs === 0).
    private function enqueueRetryAll(string $to, array $segments): void
    {
        if (($this->tun['retryMaxMs'] ?? 0) <= 0 || $segments === []) {
            return;
        }
        $to = strtolower($to);
        $q = $this->pending[$to] ?? [];
        if (count($q) + count($segments) > self::RETRY_QUEUE_MAX) {
            $this->localNak((string) ($segments[0]['mid'] ?? ''), 'queue-full');
            return;
        }
        $now = self::nowMs();
        foreach ($segments as $inner) {
            $q[] = ['inner' => $inner, 'enqueuedAt' => $now, 'nextAt' => $now + $this->tun['retryBaseMs'], 'delay' => $this->tun['retryBaseMs']];
        }
        $this->pending[$to] = $q;
    }

    // Reports a nak to this node's own ack listeners (never on the wire).
    private function localNak(string $mid, string $reason): void
    {
        foreach ($this->ackListeners as $cb) {
            $cb(['type' => 'nak', 'mid' => $mid, 'hop' => $this->cfg['label'],
                'reason' => $reason, 'to' => $this->cfg['label'],
                'from' => $this->cfg['label'], 'ttl' => Message::DEFAULT_TTL]);
        }
    }

    // Re-attempts due pending sends once per heartbeat: a landed message is
    // dropped, a stuck one backs off (delay doubles to the cap), and one past
    // its lifetime is dropped and reported to the origin's ack listeners as a
    // synthesized nak{reason:"expired"} (never on the wire).
    private function drainRetries(int $nowMs): void
    {
        foreach ($this->pending as $dest => $q) {
            $kept = [];
            foreach ($q as $p) {
                if ($nowMs < $p['nextAt']) {
                    $kept[] = $p;
                    continue;
                }
                $to = (string) ($p['inner']['to'] ?? '');
                $nh = $this->table->nextHop($to);
                // A retry is a caller's send too, so it waits while its link is
                // over the mark (D27) rather than adding to the backlog it is
                // waiting on.
                $delivered = $nh !== null && !$this->overMark($nh) && $this->sendToLink($nh, $p['inner']);
                $expired = $nowMs - $p['enqueuedAt'] > $this->tun['retryMaxMs'];
                if ($delivered || $expired) {
                    if (!$delivered && $expired) {
                        $this->localNak((string) ($p['inner']['mid'] ?? ''), 'expired');
                    }
                    continue; // drop
                }
                $p['delay'] = min($p['delay'] * 2, $this->tun['retryCapMs']);
                $p['nextAt'] = $nowMs + $p['delay'];
                $kept[] = $p;
            }
            if (empty($kept)) {
                unset($this->pending[$dest]);
            } else {
                $this->pending[$dest] = $kept;
            }
        }
    }

    // Registers a callback invoked with each ack/nak addressed to this node.
    public function onAck(callable $cb): void
    {
        $this->ackListeners[] = $cb;
    }

    // A snapshot of live sessions: peer => {epoch, th}. th is a short transcript-
    // hash prefix both ends agree on; epoch advances on rekey. The interop
    // harness dumps this via --sessions.
    public function sessionInfo(): array
    {
        $out = [];
        foreach ($this->links as $peer => $id) {
            if (!isset($this->conns[$id])) {
                continue;
            }
            $out[$peer] = [
                'epoch' => $this->conns[$id]['rekeyEpoch'] ?? 0,
                'th' => $this->conns[$id]['th'] ?? '',
            ];
        }
        return $out;
    }

    // writeKeylog appends this session's directional transport keys to the file
    // named by BONEMESH_KEYLOG, in the pinned cross-language format (security.md
    // §8): BMX3_I2R_TRAFFIC_<epoch> <hex transcript-hash> <hex key> and the R2I
    // line. A no-op unless the env is set; logs a loud warning per session.
    private function writeKeylog(int $epoch, bool $initiator, array $sess): void
    {
        $path = $this->tun['keylogPath'] ?? '';
        if ($path === '') {
            return;
        }
        $i2r = $sess['sendKey'];
        $r2i = $sess['receiveKey'];
        if (!$initiator) {
            $i2r = $sess['receiveKey'];
            $r2i = $sess['sendKey'];
        }
        $th = bin2hex($sess['h']);
        $line = fn(string $dir, string $key): string =>
            sprintf("BMX3_%s_TRAFFIC_%d %s %s\n", $dir, $epoch, $th, bin2hex($key));
        // The file holds session keys, so one this node creates is its owner's
        // alone (security.md §8): mode 0600. PHP's file functions take no
        // creation mode, so the umask is narrowed for the one write and put back;
        // a node is one synchronous process, so nothing else sees the change.
        // On Windows the umask has no effect on access.
        $umask = umask();
        umask($umask | 0077);
        try {
            file_put_contents($path, $line('I2R', $i2r) . $line('R2I', $r2i), FILE_APPEND);
        } finally {
            umask($umask);
        }
        if ($epoch === 0) {
            fwrite(STDERR, "WARNING: BONEMESH_KEYLOG is on; transport keys written to $path — forward secrecy is defeated for anyone holding that file\n");
        }
    }

    // send with an explicit initial TTL; used by tests to force a relay to
    // exhaust the hop limit and emit a NAK.
    private function sendWithTtl(string $to, $payload, int $ttl): ?string
    {
        $mid = Message::newMid();
        try {
            $segments = Chunk::split($mid, $this->cfg['label'], $to, $ttl, $payload);
        } catch (\InvalidArgumentException $e) {
            return $mid;
        }
        $nh = $this->table->nextHop($to);
        if ($nh !== null) {
            foreach ($segments as $msg) {
                $this->sendToLink($nh, $msg);
            }
        }
        return $mid;
    }

    private function sendToLink(string $label, array $inner): bool
    {
        $id = $this->links[strtolower($label)] ?? null;
        if ($id === null || !isset($this->conns[$id])) {
            return false;
        }
        if (($inner['type'] ?? null) === 'data') {
            $this->conns[$id]['lastData'] = self::nowMs();
        }
        return $this->queue($id, Frame::encode($this->conns[$id]['transport']->seal($inner)));
    }

    // Queues a sealed frame on an established conn and writes what the socket will
    // take now, without waiting for the rest (D26).
    //
    // A send used to loop in writeAll until the whole frame was out, waiting up to
    // 5 s for a peer that had stopped reading -- and this port's one loop does all
    // of its reading too, so while it waited nothing was read: two nodes writing
    // to each other faster than the other read each stalled the other, and after
    // the 5 s a frame half on the wire was abandoned, which the peer can only read
    // as a broken session. The remainder now waits in the conn's 'out' buffer and
    // serve() writes it whenever the socket is writable, between reads. The
    // queue itself never refuses a frame; what bounds it is the send mark
    // (D27), which application sends and relayed data are admitted against.
    private function queue(int $id, string $frame): bool
    {
        if (!isset($this->conns[$id])) {
            return false;
        }
        $this->conns[$id]['out'] = ($this->conns[$id]['out'] ?? '') . $frame;
        return $this->flushConn($id);
    }

    // Writes as much of a conn's queue as the socket takes right now. Returns false
    // only if the socket has failed; the queue is then dropped, and the close is
    // left to the read side, which sees the same failure -- as before, when a
    // failed write only reported false.
    private function flushConn(int $id): bool
    {
        $out = $this->conns[$id]['out'] ?? '';
        if ($out === '') {
            return true;
        }
        $n = @fwrite($this->conns[$id]['sock'], $out);
        if ($n === false) {
            $this->conns[$id]['out'] = '';
            return false;
        }
        $this->conns[$id]['out'] = (string) substr($out, $n);
        return true;
    }

    // Writes a whole frame, looping until every byte is out. Used only for the
    // handshake now, where the peer is reading by construction; an established
    // link's frames go through queue() instead, which never waits (D26).
    //
    // This port's sockets are non-blocking (stream_set_blocking(..., false)), and on a
    // non-blocking stream fwrite() writes only what fits in the kernel buffer and
    // returns that count. The previous `@fwrite(...) !== false` therefore reported
    // SUCCESS for a partial write: the peer received a truncated line, never saw its
    // terminating newline, and buffered until the frame cap killed the session.
    //
    // It could not happen while every message in the fleet was a sub-100-byte probe,
    // which is why it survived until 3.3.0 put 24000-byte segments on the wire -- and
    // it was always latent for the handshake, where security.md notes a bmx2 with
    // ML-DSA certificates "runs near 20 KB". PHP is the only port affected: Go's
    // conn.Write, Rust's write_all, Java's OutputStream.write, Elixir's
    // :gen_tcp.send, and the buffered writers in JS and Python all deliver the whole
    // buffer or fail.
    private static function writeAll($sock, string $data): bool
    {
        $total = strlen($data);
        $sent = 0;
        // Bounded so a peer that stops reading cannot wedge the loop forever.
        $deadline = microtime(true) + 5.0;
        while ($sent < $total) {
            $n = @fwrite($sock, substr($data, $sent));
            if ($n === false) {
                return false;
            }
            if ($n === 0) {
                // Would block. Wait for writability rather than spinning.
                if (microtime(true) >= $deadline) {
                    return false;
                }
                $read = [];
                $write = [$sock];
                $except = [];
                if (@stream_select($read, $write, $except, 0, 50000) === false) {
                    return false;
                }
                continue;
            }
            $sent += $n;
        }
        return true;
    }

    // Run the accept/read loop for $seconds. Fires a 1 s heartbeat (probe +
    // per-neighbor route advertisement) and, if given, an ~0.5 s $tick callback
    // (used by the mesh mode to send and dump routes) — all on this one loop.
    public function serve(float $seconds, ?callable $tick = null): void
    {
        $deadline = microtime(true) + $seconds;
        $lastTick = 0.0;
        while (microtime(true) < $deadline) {
            $read = [];
            if ($this->server !== null) {
                $read[] = $this->server;
            }
            $write = [];
            foreach ($this->conns as $conn) {
                $read[] = $conn['sock'];
                if (($conn['out'] ?? '') !== '') {
                    $write[] = $conn['sock'];
                }
            }
            foreach ($this->closing as $c) {
                $write[] = $c['sock'];
            }
            $except = null;
            $n = ($read === [] && $write === [])
                ? (usleep(200000) ?? 0)
                : @stream_select($read, $write, $except, 0, 200000);
            if ($n !== false) {
                foreach ($write as $w) {
                    $wid = (int) $w;
                    if (isset($this->conns[$wid])) {
                        $this->flushConn($wid);
                    }
                }
                $this->flushClosing(0.0);
                foreach ($read as $r) {
                    if ($this->server !== null && $r === $this->server) {
                        $this->accept();
                    } else {
                        $this->onReadable($r);
                    }
                }
            }
            $now = microtime(true);
            if ($now - $this->lastHeartbeat >= 1.0) {
                $this->heartbeat();
                $this->drainRetries(self::nowMs());
                $this->lastHeartbeat = $now;
            }
            if ($tick !== null && $now - $lastTick >= 0.5) {
                $tick($this);
                $lastTick = $now;
            }
        }
    }

    private function heartbeat(): void
    {
        $nowMs = self::nowMs();
        // Snapshot the ids first: sweepConn may close (unset) a conn mid-sweep.
        foreach (array_keys($this->conns) as $id) {
            if ($this->sweepConn($id)) {
                $this->maybeRekey($id, $nowMs);
            }
        }
    }

    // Once-per-heartbeat maintenance for one established link: tear it down if
    // it is probe-timeout dead (F3) or data-idle past the idle timeout (F4,
    // disabled at idleMs==0), otherwise send it a probe and a route
    // advertisement. Returns true if the link was kept.
    private function sweepConn(int $id): bool
    {
        $conn = $this->conns[$id] ?? null;
        if ($conn === null || ($conn['phase'] ?? '') !== 'established') {
            return false;
        }
        $now = self::nowMs();
        if ($now - ($conn['lastInbound'] ?? $now) > $this->tun['probeTimeoutMs']) {
            $this->closeConn($id);
            return false;
        }
        if ($this->tun['idleMs'] > 0 && $now - ($conn['lastData'] ?? $now) > $this->tun['idleMs']) {
            $this->sendRaw($id, Message::bye('idle'));
            $this->closeConn($id);
            return false;
        }
        $this->sendRaw($id, Message::probe($now));
        $this->sendRaw($id, Message::disco($this->table->advertiseTo($conn['peer'])));
        return true;
    }

    // F5: drives the initiator side of a periodic rekey. Abandons a stalled
    // pre-swap handshake at the rekey timeout (keeping the old keys — the safe
    // degrade against a peer that does not understand rekey), and otherwise, on
    // the session initiator only, starts a fresh BMX when the frame count or
    // session age crosses the threshold. Single-threaded, so seal-then-swap is
    // naturally atomic against other sends.
    private function maybeRekey(int $id, int $nowMs): void
    {
        $conn = $this->conns[$id] ?? null;
        if ($conn === null) {
            return;
        }
        if (($conn['rekeyHs'] ?? null) !== null) {
            if ($nowMs - ($conn['rekeyStartedAt'] ?? 0) > $this->tun['rekeyTimeoutMs']) {
                $this->conns[$id]['rekeyHs'] = null; // no swap yet; old keys stand
            }
            return;
        }
        if (($conn['rekeySession'] ?? null) !== null) {
            return; // swapped send, awaiting phase 4
        }
        if (!($conn['initiator'] ?? false)) {
            return; // only the session initiator drives rekey
        }
        $t = $conn['transport'];
        $due = $t->sendSeq() >= $this->tun['rekeyFrames']
            || $t->receiveSeq() >= $this->tun['rekeyFrames']
            || $nowMs - ($conn['establishedAt'] ?? $nowMs) >= $this->tun['rekeyMs'];
        if (!$due) {
            return;
        }
        $hs = Handshake::initiator($this->cfg['mesh'], $this->cfg['rootPublic'], self::now(), $this->cfg['cert'], $this->cfg['idPrivate']);
        $mid = Message::newMid();
        $this->sendRaw($id, ['type' => 'rekey', 'mid' => $mid, 'phase' => 1, 'body' => base64_encode($hs->writeMessage1())]);
        $this->conns[$id]['rekeyHs'] = $hs;
        $this->conns[$id]['rekeyMid'] = $mid;
        $this->conns[$id]['rekeyStartedAt'] = $nowMs;
    }

    // Advances the tunneled-BMX rekey state machine (protocol.md §5 /
    // security.md §6). BMX messages ride inside transport frames (body is the
    // base64 of the framed bmx line), so they arrive through the normal reader;
    // each side swaps its send key right after sealing its last old-key frame
    // and its receive key right after opening the peer's. A handshake error
    // abandons the rekey and keeps the old keys rather than tearing the link.
    private function handleRekey(int $id, array $msg): void
    {
        if (!isset($this->conns[$id])) {
            return;
        }
        $phase = (int) ($msg['phase'] ?? 0);
        $mid = (string) ($msg['mid'] ?? '');
        $bodyArr = isset($msg['body']) ? json_decode(trim((string) base64_decode($msg['body'], true)), true) : null;
        $t = $this->conns[$id]['transport'];
        try {
            switch ($phase) {
                case 1: // responder: accept the fresh bmx1, reply bmx2
                    $hs = Handshake::responder($this->cfg['mesh'], $this->cfg['rootPublic'], self::now(), $this->cfg['cert'], $this->cfg['idPrivate']);
                    $m2 = $hs->readMessage1WriteMessage2($bodyArr);
                    $this->conns[$id]['rekeyHs'] = $hs;
                    $this->conns[$id]['rekeyMid'] = $mid;
                    $this->conns[$id]['rekeyStartedAt'] = self::nowMs();
                    $this->sendRaw($id, ['type' => 'rekey', 'mid' => $mid, 'phase' => 2, 'body' => base64_encode($m2)]);
                    break;
                case 2: // initiator: finish with bmx3, then swap send
                    $hs = $this->conns[$id]['rekeyHs'] ?? null;
                    if ($hs === null) {
                        return;
                    }
                    $m3 = $hs->readMessage2WriteMessage3($bodyArr);
                    $sess = $hs->session();
                    $this->sendRaw($id, ['type' => 'rekey', 'mid' => $mid, 'phase' => 3, 'body' => base64_encode($m3)]);
                    $t->swapSend($sess['sendKey']); // last old-key frame sent above
                    $this->conns[$id]['rekeySession'] = $sess;
                    $this->conns[$id]['rekeyHs'] = null;
                    break;
                case 3: // responder: verify bmx3, swap receive, send phase 4, swap send
                    $hs = $this->conns[$id]['rekeyHs'] ?? null;
                    if ($hs === null) {
                        return;
                    }
                    $hs->readMessage3($bodyArr);
                    $sess = $hs->session();
                    $t->swapReceive($sess['receiveKey']); // phase-3 frame was the last old-key inbound
                    $this->sendRaw($id, ['type' => 'rekey', 'mid' => $mid, 'phase' => 4]);
                    $t->swapSend($sess['sendKey']);
                    $this->conns[$id]['rekeyHs'] = null;
                    $this->conns[$id]['rekeyEpoch'] = ($this->conns[$id]['rekeyEpoch'] ?? 0) + 1;
                    $this->conns[$id]['th'] = substr(bin2hex($sess['h']), 0, 16);
                    $this->writeKeylog($this->conns[$id]['rekeyEpoch'], $this->conns[$id]['initiator'] ?? false, $sess);
                    break;
                case 4: // initiator: swap receive; rekey complete
                    $sess = $this->conns[$id]['rekeySession'] ?? null;
                    if ($sess === null) {
                        return;
                    }
                    $t->swapReceive($sess['receiveKey']);
                    $this->conns[$id]['rekeySession'] = null;
                    $this->conns[$id]['rekeyEpoch'] = ($this->conns[$id]['rekeyEpoch'] ?? 0) + 1;
                    $this->conns[$id]['th'] = substr(bin2hex($sess['h']), 0, 16);
                    $this->writeKeylog($this->conns[$id]['rekeyEpoch'], $this->conns[$id]['initiator'] ?? false, $sess);
                    break;
            }
        } catch (\Throwable $e) {
            // Abandon a failed rekey, keeping whatever keys are current.
            $this->conns[$id]['rekeyHs'] = null;
            $this->conns[$id]['rekeySession'] = null;
        }
    }

    private function sendRaw(int $id, array $inner): void
    {
        if (isset($this->conns[$id])) {
            $this->queue($id, Frame::encode($this->conns[$id]['transport']->seal($inner)));
        }
    }

    public function kill(): void
    {
        // Say goodbye before closing (protocol.md section 8, reason 'shutdown'), so a
        // peer learns the close was deliberate instead of waiting out its probe
        // timeout. Best-effort: a link already broken simply cannot be told.
        foreach (array_keys($this->links) as $peer) {
            $this->sendToLink((string) $peer, Message::bye('shutdown'));
        }
        if ($this->server !== null) {
            fclose($this->server);
            $this->server = null;
        }
        foreach (array_keys($this->conns) as $id) {
            $this->closeConn($id);
        }
        // Nothing runs serve() after kill, so deliver the queued byes here,
        // bounded by the same deadline closeConn gives each of them.
        $this->flushClosing(self::FLUSH_DEADLINE_S);
    }

    private function accept(): void
    {
        $sock = @stream_socket_accept($this->server, 0);
        if ($sock === false) {
            return;
        }
        try {
            self::setConnOptions($sock);
        } catch (\RuntimeException $e) {
            // A socket whose options cannot be set is not taken: closed before
            // any handshake, as a refused connection.
            fclose($sock);
            return;
        }
        stream_set_blocking($sock, false);
        $hs = Handshake::responder($this->cfg['mesh'], $this->cfg['rootPublic'], self::now(), $this->cfg['cert'], $this->cfg['idPrivate']);
        $this->conns[(int) $sock] = ['sock' => $sock, 'buf' => '', 'phase' => 'resp_m1', 'hs' => $hs, 'transport' => null];
    }

    /** @param resource $sock */
    private function onReadable($sock): void
    {
        $id = (int) $sock;
        $data = @fread($sock, 65536);
        if ($data === '' || $data === false) {
            $this->closeConn($id);
            return;
        }
        $this->conns[$id]['buf'] .= $data;
        // A peer that never terminates its frame must not be able to grow this
        // buffer without limit (D21 — §0's caps were enforced per line, which only
        // happens once a newline arrives).
        $bufCap = $this->conns[$id]['phase'] === 'established'
            ? Frame::TRANSPORT_CAP
            : Frame::HANDSHAKE_CAP;
        // >= matches Go's readLine and Java's FrameCodec: a buffer that has reached
        // the cap with no newline in it cannot go on to yield a line within the cap.
        if (strpos($this->conns[$id]['buf'], "\n") === false
            && strlen($this->conns[$id]['buf']) >= $bufCap) {
            if ($this->conns[$id]['phase'] === 'established') {
                $this->protocolError($id);
            }
            $this->closeConn($id);
            return;
        }
        while (isset($this->conns[$id]) && ($nl = strpos($this->conns[$id]['buf'], "\n")) !== false) {
            $line = substr($this->conns[$id]['buf'], 0, $nl + 1);
            $this->conns[$id]['buf'] = substr($this->conns[$id]['buf'], $nl + 1);
            $cap = $this->conns[$id]['phase'] === 'established' ? Frame::TRANSPORT_CAP : Frame::HANDSHAKE_CAP;
            $res = Frame::classify($line, $cap);
            if (isset($res['reason'])) {
                // A framing fault closes the connection with no partial recovery
                // (protocol.md §2). This used to `continue` in the established
                // phase, silently skipping a frame that is not one JSON object
                // where every other port closed.
                if ($this->conns[$id]['phase'] === 'established') {
                    $this->protocolError($id);
                }
                $this->closeConn($id);
                return;
            }
            try {
                $this->process($sock, $id, $res['obj']);
            } catch (\Throwable $e) {
                // An AEAD or ordering fault tears the session down (protocol.md
                // §4): receiveSeq advances only on a successful open, so keeping
                // this link would leave it expecting a seq the peer will never
                // send again (D20).
                if (($this->conns[$id]['phase'] ?? null) === 'established') {
                    $this->protocolError($id);
                }
                $this->closeConn($id);
                return;
            }
        }
    }

    // Tells the peer why this session is closing (protocol.md section 8, reason
    // "protocol-error"). Send keys and counters are per-direction, so a
    // receive-side fault leaves this end able to seal one last frame. Best
    // effort: the socket may already be gone, and the close happens either way.
    private function protocolError(int $id): void
    {
        try {
            $this->sendRaw($id, Message::bye('protocol-error'));
        } catch (\Throwable $e) {
            // going away regardless
        }
    }

    // Closes a connection and withdraws routes through it — but only if this
    // conn is still the current link for its peer. A reconnect may have replaced
    // it, and a stale conn's death must not withdraw the live link's routes.
    //
    // What is already queued (a bye, most often) is still delivered: the conn
    // stops reading and moves to $closing, which serve() flushes and closes, for
    // at most FLUSH_DEADLINE_S so a peer that never reads cannot hold it open.
    private function closeConn(int $id): void
    {
        if (!isset($this->conns[$id])) {
            return;
        }
        $peer = $this->conns[$id]['peer'] ?? null;
        $out = $this->conns[$id]['out'] ?? '';
        if ($out !== '') {
            @stream_socket_shutdown($this->conns[$id]['sock'], STREAM_SHUT_RD);
            $this->closing[$id] = [
                'sock' => $this->conns[$id]['sock'],
                'out' => $out,
                'deadline' => microtime(true) + self::FLUSH_DEADLINE_S,
            ];
        } else {
            @fclose($this->conns[$id]['sock']);
        }
        unset($this->conns[$id]);
        if ($peer !== null && ($this->links[strtolower($peer)] ?? null) === $id) {
            unset($this->links[strtolower($peer)]);
            $this->table->removeNeighbor($peer);
        }
    }

    // How long a deliberate close waits for queued frames to reach a peer that has
    // stopped reading (the same 5000 ms the JS port's closeAfterFlush uses, D23).
    private const FLUSH_DEADLINE_S = 5.0;

    // Writes what the closing sockets will take, closing each once it is drained
    // or past its deadline. With $wait > 0, keeps at it for up to that long.
    private function flushClosing(float $wait): void
    {
        $until = microtime(true) + $wait;
        do {
            foreach ($this->closing as $id => $c) {
                $n = @fwrite($c['sock'], $c['out']);
                $left = $n === false ? '' : (string) substr($c['out'], $n);
                if ($left === '' || microtime(true) >= $c['deadline']) {
                    @fclose($c['sock']);
                    unset($this->closing[$id]);
                } else {
                    $this->closing[$id]['out'] = $left;
                }
            }
            if ($this->closing === [] || microtime(true) >= $until) {
                return;
            }
            $read = null;
            $write = array_column($this->closing, 'sock');
            $except = null;
            @stream_select($read, $write, $except, 0, 50000);
        } while (true);
    }

    /** @param resource $sock */
    private function process($sock, int $id, array $obj): void
    {
        switch ($this->conns[$id]['phase']) {
            case 'resp_m1':
                $m2 = $this->conns[$id]['hs']->readMessage1WriteMessage2($obj);
                self::writeAll($sock, $m2);
                $this->conns[$id]['phase'] = 'resp_m3';
                break;
            case 'resp_m3':
                $hs = $this->conns[$id]['hs'];
                $hs->readMessage3($obj);
                $sess = $hs->session();
                $peer = $sess['peerCert']['label'];
                $this->conns[$id]['transport'] = new Transport($sess);
                $this->conns[$id]['phase'] = 'established';
                $this->conns[$id]['peer'] = $peer;
                $this->conns[$id]['th'] = substr(bin2hex($sess['h']), 0, 16);
                $this->registerLink($id, $peer, false);
                if (isset($this->conns[$id])) {
                    $this->writeKeylog(0, false, $sess);
                }
                break;
            case 'established':
                $inner = $this->conns[$id]['transport']->open($obj);
                $this->conns[$id]['lastInbound'] = self::nowMs();
                if (($inner['type'] ?? null) === 'data') {
                    $this->conns[$id]['lastData'] = self::nowMs();
                }
                $this->handleInner($id, $this->conns[$id]['peer'], $inner);
                break;
        }
    }

    private function handleInner(int $id, string $peer, array $msg): void
    {
        switch ($msg['type'] ?? null) {
            case 'probe':
                $this->sendRaw($id, Message::echo((int) $msg['token']));
                break;
            case 'echo':
                $this->table->observeNeighbor($peer, max(0, self::nowMs() - (int) $msg['token']));
                break;
            case 'disco':
                foreach (($msg['routes'] ?? []) as $dest => $cost) {
                    $this->table->learnRoute((string) $dest, $peer, (int) $cost);
                }
                break;
            case 'data':
                $this->handleData($msg);
                break;
            case 'ack':
                $this->handleControl($msg, 'a:');
                break;
            case 'nak':
                $this->handleControl($msg, 'n:');
                break;
            case 'bye':
                // Peer is closing this session gracefully; tear it down.
                $this->closeConn($id);
                break;
            case 'rekey':
                $this->handleRekey($id, $msg);
                break;
        }
    }

    private function handleData(array $msg): void
    {
        $mid = (string) ($msg['mid'] ?? '');
        $chunkIdx = is_array($msg['chunk'] ?? null) && isset($msg['chunk']['i'])
            ? (int) $msg['chunk']['i']
            : -1;
        if ($this->dedup->sawBefore('d:' . $mid . ':' . $chunkIdx)) {
            return;
        }
        $to = (string) ($msg['to'] ?? '');
        $from = (string) ($msg['from'] ?? '');
        if (strtolower($to) === strtolower($this->cfg['label'])) {
            $whole = $this->reassembler->offer($msg, self::nowMs());
            if ($whole === null) {
                return; // still incomplete, or refused by a §0 bound
            }
            foreach ($this->listeners as $cb) {
                $cb($whole[0]);
            }
            // F6: acknowledge receipt back toward the origin -- once, when the whole
            // message is reassembled, never per segment (§6.1, Ack).
            if ($from !== '' && strtolower($from) !== strtolower($this->cfg['label'])) {
                $this->routeControl(Message::ackTo($mid, $this->cfg['label'], $from, Message::DEFAULT_TTL));
            }
            return;
        }
        $ttl = (int) ($msg['ttl'] ?? 0) - 1;
        if ($ttl <= 0) {
            // F6/D4: the relay that dropped it names itself as the failing hop.
            $this->emitNak($mid, $from, 'ttl');
            return;
        }
        $nh = $this->table->nextHop($to);
        if ($nh === null) {
            $this->emitNak($mid, $from, 'no-route');
            return;
        }
        if ($this->overMark($nh)) {
            // Relayed data is held to the same send mark as the origin's (D27):
            // without it the bound held at the sender and not one hop on. The
            // segment is dropped here and the origin told which onward link is
            // backed up; the receiver sweeps the partial (chunk timeout).
            $this->emitNakHop($mid, $from, $nh, 'congested');
            return;
        }
        $fwd = $msg;
        $fwd['ttl'] = $ttl;
        if (!$this->sendToLink($nh, $fwd)) {
            // The next-hop link died between routing and writing; name it as the
            // failing hop so the origin learns which hop broke (F2/D4).
            $this->emitNakHop($mid, $from, $nh, 'link-dead');
        }
    }

    // Relays or delivers an ack/nak (routed back toward the origin like data). A
    // type-prefixed dedup key keeps a relayed ack from colliding with the data
    // it answers (same mid). ack/nak are never themselves ack'd or nak'd.
    private function handleControl(array $msg, string $prefix): void
    {
        $mid = (string) ($msg['mid'] ?? '');
        if ($this->dedup->sawBefore($prefix . $mid)) {
            return;
        }
        $to = (string) ($msg['to'] ?? '');
        if (strtolower($to) === strtolower($this->cfg['label'])) {
            foreach ($this->ackListeners as $cb) {
                $cb($msg);
            }
            return;
        }
        $ttl = (int) ($msg['ttl'] ?? 0) - 1;
        if ($ttl <= 0) {
            return; // drop silently; no nak-of-nak
        }
        $nh = $this->table->nextHop($to);
        if ($nh === null) {
            return;
        }
        $fwd = $msg;
        $fwd['ttl'] = $ttl;
        $this->sendToLink($nh, $fwd);
    }

    // Sends a NAK back toward the origin naming this node as the failing hop.
    // Best-effort: dropped if it cannot itself be routed (no recursion).
    private function emitNak(string $mid, string $origin, string $reason): void
    {
        $this->emitNakHop($mid, $origin, $this->cfg['label'], $reason);
    }

    // Sends a NAK naming an explicit failing hop (this node for a local drop,
    // the next-hop label for a dead onward link).
    private function emitNakHop(string $mid, string $origin, string $hop, string $reason): void
    {
        if ($origin === '' || strtolower($origin) === strtolower($this->cfg['label'])) {
            return;
        }
        $this->routeControl(Message::nak($mid, $this->cfg['label'], $origin, $hop, $reason, Message::DEFAULT_TTL));
    }

    // Sends a freshly-built ack/nak toward its destination, dropping silently if
    // there is no route (never producing a control-of-control).
    private function routeControl(array $msg): void
    {
        $nh = $this->table->nextHop((string) ($msg['to'] ?? ''));
        if ($nh === null) {
            return;
        }
        $this->sendToLink($nh, $msg);
    }

    /** @param resource $sock */
    private static function readFrameBlocking($sock, int $cap): array
    {
        $line = fgets($sock, $cap + 2);
        if ($line === false) {
            throw new \RuntimeException('connection closed during handshake');
        }
        $res = Frame::classify($line, $cap);
        if (isset($res['reason'])) {
            throw new \RuntimeException('bad handshake frame: ' . $res['reason']);
        }
        return $res['obj'];
    }

    private static function now(): int
    {
        return time();
    }

    private static function nowMs(): int
    {
        return (int) (microtime(true) * 1000);
    }
}
