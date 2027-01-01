defmodule Bonemesh.SocketTest do
  # protocol.md §3.1: a node's sockets behave the same in every implementation.
  # Each option is read back from the real socket with :inet.getopts rather than
  # from the option list the code passes, so a test fails if the option never
  # reached the kernel.
  #
  # Sockets inside a node are found from the outside: the test holds one end of
  # each connection, so the node's end is the port whose peer (or local) address
  # is that end's local (or peer) address.
  #
  # Host-dependent tests carry a tag (see test_helper.exs): :ipv6,
  # :ipv6_loopback, :no_ipv6, :time_wait. Each is excluded, with a printed reason,
  # only on a host that cannot exercise it.
  #
  # What this does NOT prove: the listen backlog. gen_tcp cannot read it back and
  # the kernel caps it, so the 65535 request is visible only as a queue that does
  # not overflow under load, which is the interop tier's to show.
  use ExUnit.Case, async: false

  alias Bonemesh.{Cert, Crypto, Node}

  @mesh "acme-prod"
  @any6 {0, 0, 0, 0, 0, 0, 0, 0}
  @any4 {0, 0, 0, 0}
  @lo6 {0, 0, 0, 0, 0, 0, 0, 1}
  @lo4 {127, 0, 0, 1}
  @raw [:binary, {:active, false}]

  setup do
    {root_pub, root_priv} = Crypto.mldsa_generate(:mldsa87)
    %{root_pub: root_pub, root_priv: root_priv}
  end

  defp node_opts(ctx, label, extra) do
    {pub, priv} = Crypto.mldsa_generate(:mldsa65)
    now = System.system_time(:second)
    cert = Cert.new(@mesh, label, pub, now - 100, now + 3600) |> Cert.sign(ctx.root_priv)

    Keyword.merge(
      [label: label, mesh: @mesh, root_public: ctx.root_pub, cert: cert, id_public: pub, id_private: priv, port: 0],
      extra
    )
  end

  defp start_node(ctx, label, extra \\ []) do
    {:ok, node} = Node.start_link(node_opts(ctx, label, extra))
    on_exit(fn -> stop_quietly(node) end)
    node
  end

  # Same teardown rule as node_lifecycle_test.exs: "already gone" is not a failure.
  defp stop_quietly(node) do
    try do
      if Process.alive?(node), do: Node.stop(node)
    catch
      :exit, {reason, _} when reason in [:shutdown, :noproc, :normal] -> :ok
      :exit, reason when reason in [:shutdown, :noproc, :normal] -> :ok
    end
  end

  defp listener(node), do: :sys.get_state(node).listen

  defp sockname!(sock) do
    {:ok, addr} = :inet.sockname(sock)
    addr
  end

  # The node-side end of a connection whose other end the test holds: the one TCP
  # port whose peer address is `addr`. Waits briefly for the accept to happen.
  defp port_with(field, addr, deadline \\ System.monotonic_time(:millisecond) + 2000) do
    found =
      for p <- Port.list(), :erlang.port_info(p, :name) == {:name, ~c"tcp_inet"}, apply(:inet, field, [p]) == {:ok, addr}, do: p

    cond do
      found != [] ->
        [p] = found
        p

      System.monotonic_time(:millisecond) > deadline ->
        flunk("no TCP port with #{field} #{inspect(addr)}")

      true ->
        Process.sleep(20)
        port_with(field, addr, deadline)
    end
  end

  # An IPv4 peer's address as a dual-stack listener reports it: v4-mapped.
  defp mapped({a, b, c, d}), do: {0, 0, 0, 0, 0, 0xFFFF, a * 256 + b, c * 256 + d}

  # --- Listening socket ---

  test "the listening socket has SO_REUSEADDR on", ctx do
    node = start_node(ctx, "alpha")
    assert {:ok, [reuseaddr: true]} = :inet.getopts(listener(node), [:reuseaddr])
  end

  # IPV6_V6ONLY on a socket. OTP on Windows reports the named option wrongly
  # (true after a raw clear that works), so there it is read back raw. Winsock
  # answers with however many bytes it likes (one, under Wine, for a DWORD
  # option), so any nonzero byte means on.
  defp v6only(sock) do
    case :os.type() do
      {:win32, _} ->
        {:ok, [{:raw, 41, 27, bytes}]} = :inet.getopts(sock, [{:raw, 41, 27, 4}])
        true = byte_size(bytes) > 0
        :binary.decode_unsigned(bytes) != 0

      _ ->
        {:ok, [ipv6_v6only: v]} = :inet.getopts(sock, [:ipv6_v6only])
        v
    end
  end

  @tag :ipv6
  test "by default a node listens on :: with IPV6_V6ONLY off, and an IPv4 peer is accepted", ctx do
    alpha = start_node(ctx, "alpha")
    beta = start_node(ctx, "beta")
    port = Node.port(beta)

    assert {@any6, ^port} = sockname!(listener(beta))
    assert v6only(listener(beta)) == false

    # A raw IPv4 connection is accepted, as a v4-mapped peer.
    {:ok, c} = :gen_tcp.connect(@lo4, port, @raw, 2000)
    {_, cport} = sockname!(c)
    assert is_port(port_with(:peername, {mapped(@lo4), cport}))
    :gen_tcp.close(c)

    # And a whole node-to-node session over IPv4 comes up.
    assert {:ok, "beta"} = Node.connect(alpha, "127.0.0.1", port)
  end

  @tag :no_ipv6
  test "on a host without IPv6, a node with no listen host binds 0.0.0.0 instead", ctx do
    node = start_node(ctx, "alpha")
    port = Node.port(node)
    assert {@any4, ^port} = sockname!(listener(node))
  end

  test "listen_host 127.0.0.1 binds that address over IPv4 only", ctx do
    alpha = start_node(ctx, "alpha")
    beta = start_node(ctx, "beta", listen_host: "127.0.0.1")
    port = Node.port(beta)

    assert {@lo4, ^port} = sockname!(listener(beta))
    assert {:ok, "beta"} = Node.connect(alpha, "127.0.0.1", port)
  end

  @tag :ipv6_loopback
  test "listen_host 127.0.0.1 refuses a dial to ::1", ctx do
    beta = start_node(ctx, "beta", listen_host: "127.0.0.1")
    assert {:error, :econnrefused} = :gen_tcp.connect(@lo6, Node.port(beta), [:inet6 | @raw], 2000)
  end

  test "listen_host given as a tuple or charlist is used as given", ctx do
    a = start_node(ctx, "alpha", listen_host: @lo4)
    b = start_node(ctx, "beta", listen_host: ~c"127.0.0.1")
    assert {@lo4, _} = sockname!(listener(a))
    assert {@lo4, _} = sockname!(listener(b))
  end

  test "an explicit listen host that cannot be bound fails the start and never falls back", ctx do
    Process.flag(:trap_exit, true)
    # 192.0.2.1 (TEST-NET-1) is no local address, so bind answers EADDRNOTAVAIL --
    # one of the very errors an unset host would fall back on.
    assert {:error, {:listen, :eaddrnotavail}} = Node.start_link(node_opts(ctx, "alpha", listen_host: "192.0.2.1"))
    assert {:error, {:listen, {:listen_host_not_a_literal_ip_address, "peer.example"}}} =
             Node.start_link(node_opts(ctx, "alpha", listen_host: "peer.example"))
  end

  # The original divergence (interop/tier10.sh): every other port rebound a port
  # held by a connection in TIME_WAIT; this one failed with :eaddrinuse.
  @tag :time_wait
  test "a node restarted on its port binds while a connection sits in TIME_WAIT", ctx do
    first = start_node(ctx, "alpha")
    port = Node.port(first)
    old = listener(first)
    {host, _} = sockname!(old)

    # The side that closes first holds TIME_WAIT, so make the node close first: a
    # line that is no handshake message makes its responder drop the connection.
    {:ok, c} = :gen_tcp.connect(@lo4, port, @raw, 2000)
    :ok = :gen_tcp.send(c, "not a handshake\n")
    assert {:error, :closed} = :gen_tcp.recv(c, 0, 5000)
    :gen_tcp.close(c)
    Node.stop(first)

    # Preconditions, asserted before the claim: the old listener is gone, and yet
    # the port is held -- a bind of the same address without SO_REUSEADDR is
    # refused. With the listener closed, only the TIME_WAIT can be holding it.
    assert :erlang.port_info(old) == :undefined, "the stopped node's listener is still open"
    # The probe is dual-stack like the listener, so on Windows, where an IPv6
    # socket defaults to v6-only, it still contends with the IPv4 connection's
    # TIME_WAIT.
    family = if tuple_size(host) == 8, do: [:inet6, Node.v6only_off()], else: [:inet]
    probe = :gen_tcp.listen(port, family ++ [{:ip, host}, {:reuseaddr, false}])
    assert {:error, :eaddrinuse} = probe, "no TIME_WAIT held port #{port}, so this run proves nothing: #{inspect(probe)}"

    second = start_node(ctx, "alpha", port: port)
    assert Node.port(second) == port
  end

  # --- Accepted and dialed sockets ---

  test "an accepted socket has TCP_NODELAY on and SO_KEEPALIVE off", ctx do
    node = start_node(ctx, "alpha", listen_host: "127.0.0.1")
    {:ok, c} = :gen_tcp.connect(@lo4, Node.port(node), @raw, 2000)
    accepted = port_with(:peername, sockname!(c))

    assert {:ok, opts} = :inet.getopts(accepted, [:nodelay, :keepalive])
    assert Keyword.fetch!(opts, :nodelay) == true
    assert Keyword.fetch!(opts, :keepalive) == false
    :gen_tcp.close(c)
  end

  test "a dialed socket has TCP_NODELAY on and SO_KEEPALIVE off", ctx do
    node = start_node(ctx, "alpha")
    {:ok, l} = :gen_tcp.listen(0, [{:ip, @lo4} | @raw])
    {:ok, lport} = :inet.port(l)

    # The node dials and then waits for a handshake reply that never comes; the
    # test reads the node's socket meanwhile, then closes its end to end the dial.
    task = Task.async(fn -> Node.connect(node, "127.0.0.1", lport) end)
    {:ok, a} = :gen_tcp.accept(l, 5000)
    dialed = port_with(:sockname, elem(:inet.peername(a), 1))

    assert {:ok, opts} = :inet.getopts(dialed, [:nodelay, :keepalive])
    assert Keyword.fetch!(opts, :nodelay) == true
    assert Keyword.fetch!(opts, :keepalive) == false

    :gen_tcp.close(a)
    assert {:error, _} = Task.await(task, 10_000)
  end

  # --- Listen fallback (seam) ---

  defp scripted_listen(answers) do
    me = self()

    fn port, ip ->
      Kernel.send(me, {:listen_called, port, ip})
      Map.fetch!(answers, ip)
    end
  end

  defp listen_calls do
    receive do
      {:listen_called, port, ip} -> [{port, ip} | listen_calls()]
    after
      0 -> []
    end
  end

  # Listen host (§3.1): a literal IP address, never a name, refused before any
  # socket is made; the empty string means unset. The same vectors are in every
  # port's suite, written out rather than shared.
  @listen_hosts_accepted ["127.0.0.1", "0.0.0.0", "::", "::1", "2001:DB8::1", "1:2:3:4:5:6:1.2.3.4"]
  @listen_hosts_refused [
    "localhost",
    "peer.example",
    "127.1",
    "01.2.3.4",
    "1.2.3.256",
    "1.2.3.4.5",
    "[::1]",
    "fe80::1%1",
    "::ffff:127.0.0.1",
    " 127.0.0.1",
    "127.0.0.1 "
  ]

  test "a listen host is a literal IP address" do
    for h <- @listen_hosts_accepted, do: assert({:ok, _} = Node.listen_address(h), "refused #{inspect(h)}")
    for h <- @listen_hosts_refused, do: assert(Node.listen_address(h) == :error, "accepted #{inspect(h)}")
    # Erlang's own address tuple is held to the same rule.
    assert Node.listen_address({0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 1}) == :error
  end

  test "a listen host that is not a literal is refused before any socket" do
    for h <- @listen_hosts_refused do
      listen = scripted_listen(%{})
      assert Node.open_listener(4711, h, listen) == {:error, {:listen_host_not_a_literal_ip_address, h}}
      assert listen_calls() == [], "a bind was attempted for #{inspect(h)}"
    end
  end

  test "an empty listen host is unset" do
    for h <- ["", ~c""] do
      listen = scripted_listen(%{@any6 => {:ok, :v6_socket}})
      assert Node.open_listener(4711, h, listen) == {:ok, :v6_socket}
      assert listen_calls() == [{4711, @any6}]
    end
  end

  test "unset listen host falls back to 0.0.0.0 for each no-IPv6 error" do
    for reason <- [:eafnosupport, :eaddrnotavail, :eprotonosupport] do
      listen = scripted_listen(%{@any6 => {:error, reason}, @any4 => {:ok, :v4_socket}})
      assert Node.open_listener(4711, nil, listen) == {:ok, :v4_socket}, "no fallback on #{reason}"
      assert listen_calls() == [{4711, @any6}, {4711, @any4}]
    end
  end

  test "unset listen host binds :: alone when that works" do
    listen = scripted_listen(%{@any6 => {:ok, :v6_socket}})
    assert Node.open_listener(4711, nil, listen) == {:ok, :v6_socket}
    assert listen_calls() == [{4711, @any6}]
  end

  test "unset listen host does not fall back on an error that is not a missing IPv6" do
    listen = scripted_listen(%{@any6 => {:error, :eaddrinuse}, @any4 => {:ok, :v4_socket}})
    assert Node.open_listener(4711, nil, listen) == {:error, :eaddrinuse}
    assert listen_calls() == [{4711, @any6}]
  end

  test "an explicit listen host never falls back, even on a no-IPv6 error" do
    for host <- ["::", ~c"::", @any6] do
      listen = scripted_listen(%{@any6 => {:error, :eafnosupport}, @any4 => {:ok, :v4_socket}})
      assert Node.open_listener(4711, host, listen) == {:error, :eafnosupport}
      assert listen_calls() == [{4711, @any6}]
    end
  end

  test "listen options: reuseaddr, backlog 65535, and v6only off on IPv6" do
    v6 = Node.listen_opts(@any6)
    v4 = Node.listen_opts(@any4)
    for opts <- [v6, v4], do: assert({:reuseaddr, true} in opts and {:backlog, 65_535} in opts)
    assert :inet6 in v6 and {:ip, @any6} in v6

    # Written out here rather than read from Node: OTP on Windows refuses the
    # named option, so there it is the raw Winsock setsockopt.
    off =
      case :os.type() do
        {:win32, _} -> {:raw, 41, 27, <<0::32-native>>}
        _ -> {:ipv6_v6only, false}
      end

    assert off in v6
    assert :inet in v4 and {:ip, @any4} in v4
  end

  # --- Dial (seam, and real sockets) ---

  @a6 {0x2001, 0xDB8, 0, 0, 0, 0, 0, 6}
  @a4a {192, 0, 2, 1}
  @a4b {192, 0, 2, 2}

  defp now, do: System.monotonic_time(:millisecond)

  # A resolver seam: records the name and the timeout it was given, takes
  # `delay_ms`, then gives `answer`, a list in whatever order the test chose.
  defp resolver(answer, delay_ms \\ 0) do
    me = self()

    fn name, timeout ->
      Kernel.send(me, {:resolve, name, timeout})
      Process.sleep(delay_ms)
      answer
    end
  end

  # A connect that records each attempt -- the process it ran in, its address, the
  # timeout it was given and when it started and ended -- then runs `behave`.
  defp recording_connect(behave) do
    me = self()

    fn ip, port, opts, timeout ->
      t0 = now()
      result = behave.(ip, port, opts, timeout)
      Kernel.send(me, {:attempt, self(), ip, timeout, t0, now()})
      result
    end
  end

  defp attempts do
    receive do
      {:attempt, pid, ip, timeout, t0, t1} -> [%{pid: pid, ip: ip, timeout: timeout, t0: t0, t1: t1} | attempts()]
    after
      0 -> []
    end
  end

  # The dial order (§3.1) depends only on the set the resolver gave: duplicates
  # removed, IPv6 first, then IPv4, each ascending by address bytes, so
  # 192.0.2.2 comes before 192.0.2.10 where a text sort would not. The same set
  # is in every port's suite, written out rather than shared.
  test "dial tries the spec order of the resolver's set" do
    ip = fn s -> {:ok, a} = :inet.parse_strict_address(String.to_charlist(s)); a end
    given = ~w(192.0.2.2 2001:db8::2 192.0.2.10 2001:db8::1 192.0.2.2 10.0.0.1 2001:db8::1 ::1)
    want = ~w(::1 2001:db8::1 2001:db8::2 10.0.0.1 192.0.2.2 192.0.2.10)
    connect = recording_connect(fn _, _, _, _ -> {:error, :econnrefused} end)
    assert Node.dial_socket("peer.example", 4711, resolver({:ok, Enum.map(given, ip)}), connect) == {:error, :econnrefused}
    assert Enum.map(attempts(), & &1.ip) == Enum.map(want, ip)
  end

  test "dial tries addresses one at a time, each with all that remains of one 5 s deadline" do
    # Already in the dial order. The lookup takes 100 ms, so resolution visibly
    # spends the same deadline.
    resolve = resolver({:ok, [@a6, @a4a, @a4b]}, 100)

    connect =
      recording_connect(fn
        @a4b, _, _, _ -> {:ok, :socket}
        _, _, _, _ -> Process.sleep(300) && {:error, :econnrefused}
      end)

    started = now()
    assert Node.dial_socket("peer.example", 4711, resolve, connect) == {:ok, :socket}

    assert_received {:resolve, ~c"peer.example", t}
    refute_received {:resolve, _, _}, "the dial asked the resolver more than once"
    assert t > 4900 and t <= 5000, "the lookup was not given the dial's deadline: #{t}"

    tried = attempts()
    assert Enum.map(tried, & &1.ip) == [@a6, @a4a, @a4b]
    # Sequential: every attempt ran in the caller, and none started before the one
    # before it ended.
    assert Enum.all?(tried, &(&1.pid == self())), "an attempt ran in another process"
    for [x, y] <- Enum.chunk_every(tried, 2, 1, :discard), do: assert(y.t0 >= x.t1, "attempts overlapped")
    # One deadline, not divided: the first attempt may use (almost) all 5 s, and
    # each later one gets what remains -- about 300 ms less each time.
    [first, second, third] = Enum.map(tried, & &1.timeout)
    assert first > 4800 and first <= 4900, "first attempt got #{first} ms, not all that remained after resolving"
    assert_in_delta second, 5000 - (Enum.at(tried, 1).t0 - started), 20
    assert_in_delta third, 5000 - (Enum.at(tried, 2).t0 - started), 20
    assert second < first - 250 and third < second - 250
  end

  test "dial makes no further attempt once the deadline is spent" do
    resolve = resolver({:ok, [@a6, @a4a]})

    # The first attempt uses everything it is given, as a black-holed SYN would.
    connect = recording_connect(fn _, _, _, timeout -> Process.sleep(timeout) && {:error, :timeout} end)

    started = now()
    assert Node.dial_socket("peer.example", 4711, resolve, connect) == {:error, :timeout}
    elapsed = now() - started
    assert elapsed >= 5000 and elapsed < 5300, "the dial took #{elapsed} ms"
    assert Enum.map(attempts(), & &1.ip) == [@a6]
  end

  test "dial reports the resolver's error, and an empty answer as nxdomain, without an attempt" do
    connect = recording_connect(fn _, _, _, _ -> {:ok, :socket} end)
    assert Node.dial_socket("peer.example", 4711, resolver({:error, :enoname}), connect) == {:error, :enoname}
    assert Node.dial_socket("peer.example", 4711, resolver({:ok, []}), connect) == {:error, :nxdomain}
    assert attempts() == []
  end

  test "dial of a literal address makes one attempt at it and never resolves" do
    resolve = fn _, _ -> flunk("a literal address was handed to the resolver") end
    connect = recording_connect(fn _, _, _, _ -> {:error, :econnrefused} end)
    assert Node.dial_socket("::1", 4711, resolve, connect) == {:error, :econnrefused}
    assert Enum.map(attempts(), & &1.ip) == [@lo6]
  end

  test "dial connects each address in its own family with nodelay on and keepalive off" do
    resolve = resolver({:ok, [@a6, @a4a]})
    me = self()

    connect = fn ip, _, opts, _ ->
      Kernel.send(me, {:opts, ip, opts})
      {:error, :econnrefused}
    end

    Node.dial_socket("peer.example", 4711, resolve, connect)
    assert_received {:opts, @a6, o6}
    assert_received {:opts, @a4a, o4}
    assert :inet6 in o6 and :inet in o4
    for o <- [o6, o4], do: assert({:nodelay, true} in o and {:keepalive, false} in o)
  end

  # --- The default resolver: both families, one bound ---

  test "the resolver asks for each family and answers the union" do
    me = self()

    getaddrs = fn name, family ->
      Kernel.send(me, {:getaddrs, name, family})
      {:ok, if(family == :inet6, do: [@a6], else: [@a4a, @a4b])}
    end

    assert {:ok, addrs} = Node.resolve_host(~c"peer.example", 5000, getaddrs)
    assert Enum.sort(addrs) == Enum.sort([@a6, @a4a, @a4b])
    assert_received {:getaddrs, ~c"peer.example", :inet6}
    assert_received {:getaddrs, ~c"peer.example", :inet}
    refute_received {:getaddrs, _, _}
  end

  test "a family with no addresses is not a failure; both failing is" do
    only = fn fam, ips -> fn _, f -> if f == fam, do: {:ok, ips}, else: {:error, :nxdomain} end end
    assert Node.resolve_host(~c"x", 5000, only.(:inet, [@a4a])) == {:ok, [@a4a]}
    assert Node.resolve_host(~c"x", 5000, only.(:inet6, [@a6])) == {:ok, [@a6]}

    assert Node.resolve_host(~c"x", 5000, fn _, _ -> {:error, :nxdomain} end) == {:error, :nxdomain}
    # A real failure is named over the absent family's :nxdomain, whichever family had it.
    for {f6, f4} <- [{:nxdomain, :etimedout}, {:etimedout, :nxdomain}] do
      getaddrs = fn _, fam -> {:error, if(fam == :inet6, do: f6, else: f4)} end
      assert Node.resolve_host(~c"x", 5000, getaddrs) == {:error, :etimedout}
    end
  end

  test "the resolver gives up at its timeout, across both lookups" do
    slow = fn _, _ -> Process.sleep(70) && {:ok, [@a4a]} end
    started = now()
    assert Node.resolve_host(~c"x", 100, slow) == {:error, :timeout}
    elapsed = now() - started
    assert elapsed >= 100 and elapsed < 400, "the lookup took #{elapsed} ms against a 100 ms timeout"
  end

  test "the real resolver answers both families of localhost" do
    # Oracle for content: :inet.getaddrs, one family per call. That is also what
    # the resolver calls, so the content check is not independent of it; what is
    # independent is the precondition (this host resolves both loopbacks) and
    # the claim that BOTH come back. That claim failed in a Linux container and
    # under Wine while the resolver was one :net.getaddrinfo call (D42).
    {:ok, v4} = :inet.getaddrs(~c"localhost", :inet)
    {:ok, v6} = :inet.getaddrs(~c"localhost", :inet6)
    assert @lo4 in v4 and @lo6 in v6, "localhost lacks 127.0.0.1 or ::1 here, so this test would prove nothing"

    assert {:ok, addrs} = Node.resolve_host(~c"localhost", 5000)
    assert @lo4 in addrs and @lo6 in addrs
    assert Enum.all?(addrs, &(&1 in v4 or &1 in v6))
  end

  test "a real dial of localhost tries ::1 (when it resolves) before 127.0.0.1" do
    # Only 127.0.0.1 listens. The dial order puts IPv6 first whatever order
    # the real resolver answers in (on this FreeBSD jail it answers 127.0.0.1
    # first), so ::1, where localhost has it, is tried and refused before
    # 127.0.0.1 connects.
    assert {:ok, addrs} = Node.resolve_host(~c"localhost", 5000)
    assert @lo4 in addrs, "localhost has no 127.0.0.1 here"
    assert Enum.sort(addrs) |> Enum.uniq() |> Enum.all?(&(&1 in [@lo4, @lo6])), "localhost is more than the loopbacks here"
    expected = if @lo6 in addrs, do: [@lo6, @lo4], else: [@lo4]

    {:ok, l} = :gen_tcp.listen(0, [{:ip, @lo4} | @raw])
    {:ok, lport} = :inet.port(l)
    connect = recording_connect(&:gen_tcp.connect/4)

    assert {:ok, s} = Node.dial_socket("localhost", lport, &Node.resolve_host/2, connect)
    assert {:ok, {@lo4, ^lport}} = :inet.peername(s)
    assert Enum.map(attempts(), & &1.ip) == expected
    :gen_tcp.close(s)
    :gen_tcp.close(l)
  end
end
