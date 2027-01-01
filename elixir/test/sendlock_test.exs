defmodule Bonemesh.SendLockTest do
  # D26: a link process must never block on a send, or it stops reading.
  #
  # The link process sealed and :gen_tcp.send-ed each frame itself, and it is
  # also the only process that reads its socket (active: :once, re-armed after
  # each frame). When both ends were writing faster than the other read, each
  # link process blocked in send on a full socket, stopped reading, and so never
  # drained the other: the link wedged for good. Frames now go to a writer
  # process whose mailbox is the queue.
  #
  # What these tests do NOT prove: anything about memory -- the writer's mailbox
  # is unbounded by design, as the JS and Python ports' socket buffers always
  # were. Nor is "a closed link stops reading" tested here as it is in Go, Rust
  # and Java: in this port the reader is the link process, which exits when it
  # hands the socket to its writer, so it cannot go on reading.
  use ExUnit.Case, async: false

  alias Bonemesh.{Cert, Crypto, Handshake, Node, Transport}

  @mesh "acme-prod"

  setup do
    {root_pub, root_priv} = Crypto.mldsa_generate(:mldsa87)
    %{root_pub: root_pub, root_priv: root_priv}
  end

  defp cert(ctx, label) do
    {pub, priv} = Crypto.mldsa_generate(:mldsa65)
    now = System.system_time(:second)
    {Cert.new(@mesh, label, pub, now - 100, now + 3600) |> Cert.sign(ctx.root_priv), pub, priv}
  end

  defp start_node(ctx, label) do
    {cert, pub, priv} = cert(ctx, label)

    {:ok, node} =
      Node.start_link(
        label: label,
        mesh: @mesh,
        root_public: ctx.root_pub,
        cert: cert,
        id_public: pub,
        id_private: priv,
        port: 0
      )

    on_exit(fn ->
      try do
        if Process.alive?(node), do: Node.stop(node)
      catch
        :exit, {reason, _} when reason in [:shutdown, :noproc, :normal] -> :ok
        :exit, reason when reason in [:shutdown, :noproc, :normal] -> :ok
      end
    end)

    node
  end

  # The close tests back several MB up behind a peer that never reads, which is
  # what a deliberate close must flush (or give up on). With the send mark (D27)
  # most of those sends would be refused before reaching the queue, so these
  # nodes run with the mark off -- 3.3.3's behaviour, which is what the close
  # path still has to handle when BONEMESH_SEND_HWM_BYTES=0.
  defp start_node_unmarked(ctx, label) do
    System.put_env("BONEMESH_SEND_HWM_BYTES", "0")

    try do
      start_node(ctx, label)
    after
      System.delete_env("BONEMESH_SEND_HWM_BYTES")
    end
  end

  defp wait_until(f, ms) do
    deadline = System.monotonic_time(:millisecond) + ms
    do_wait(f, deadline)
  end

  defp do_wait(f, deadline) do
    cond do
      f.() -> :ok
      System.monotonic_time(:millisecond) > deadline -> flunk("condition never held")
      true -> Process.sleep(20) && do_wait(f, deadline)
    end
  end

  # A real BMX initiator over a raw socket that reads nothing until told to.
  defp handshake(ctx, node, label) do
    {cert, pub, priv} = cert(ctx, label)
    now = System.system_time(:second)

    {:ok, sock} =
      :gen_tcp.connect(
        {127, 0, 0, 1},
        Node.port(node),
        [:binary, {:packet, :line}, {:active, false}, {:packet_size, 200_000}, {:buffer, 200_000}]
      )

    hs = Handshake.initiator(@mesh, ctx.root_pub, now, cert, pub, priv)
    {m1, hs} = Handshake.write_message1(hs)
    :ok = :gen_tcp.send(sock, m1)
    {:ok, m2} = :gen_tcp.recv(sock, 0, 5000)
    {:ok, m3, hs} = Handshake.read_message2_write_message3(hs, m2)
    :ok = :gen_tcp.send(sock, m3)
    wait_until(fn -> Map.has_key?(:sys.get_state(node).links, label) end, 5000)
    {sock, Transport.session(Handshake.session(hs))}
  end

  # The node's end of the connection whose other end is `sock`, found by the
  # peer's port: a dual-stack listener names an IPv4 peer by its IPv4-mapped
  # address, so the addresses need not match as written.
  defp link_socket(sock) do
    {:ok, {_, peer_port}} = :inet.sockname(sock)

    [link] =
      for p <- Port.list(),
          Port.info(p, :name) == {:name, ~c"tcp_inet"},
          match?({:ok, {_, ^peer_port}}, :inet.peername(p)),
          do: p

    link
  end

  defp writer_of(node, label) do
    %{pid: link} = :sys.get_state(node).links[label]
    Kernel.send(link, {:writer_pid, self()})

    receive do
      {:writer_pid, w} -> w
    after
      2000 -> flunk("the link never named its writer")
    end
  end

  defp count_data(target, n, deadline) do
    receive do
      {:bonemesh_data, _} -> count_data(target, n + 1, deadline)
    after
      0 ->
        cond do
          n >= target -> n
          System.monotonic_time(:millisecond) > deadline -> n
          true -> Process.sleep(10) && count_data(target, n, deadline)
        end
    end
  end

  defp send_until_taken(node, to, payload) do
    unless Node.send(node, to, payload) do
      Process.sleep(5)
      send_until_taken(node, to, payload)
    end
  end

  # Two nodes flood each other at once; every payload each side sent must
  # arrive at the other, inside a deadline the old code never met.
  test "both ends sending at once do not wedge the link", ctx do
    count = 1500
    pad = String.duplicate("x", 8000)
    # A refused send is retried below, as a caller does (D27); the node's own
    # retry queue is off so each payload is delivered exactly once.
    System.put_env("BONEMESH_RETRY_MAX_MS", "0")
    alpha = start_node(ctx, "alpha")
    beta = start_node(ctx, "beta")
    System.delete_env("BONEMESH_RETRY_MAX_MS")
    me = self()

    got_a =
      spawn(fn ->
        receive do: (:go ->
                       Kernel.send(
                         me,
                         {:a, count_data(count, 0, System.monotonic_time(:millisecond) + 120_000)}
                       ))
      end)

    got_b =
      spawn(fn ->
        receive do: (:go ->
                       Kernel.send(
                         me,
                         {:b, count_data(count, 0, System.monotonic_time(:millisecond) + 120_000)}
                       ))
      end)

    Node.add_listener(alpha, got_a)
    Node.add_listener(beta, got_b)
    {:ok, _} = Node.connect(alpha, ~c"127.0.0.1", Node.port(beta))
    wait_until(fn -> Map.has_key?(:sys.get_state(beta).links, "alpha") end, 5000)
    Kernel.send(got_a, :go)
    Kernel.send(got_b, :go)

    for {from, to} <- [{alpha, "beta"}, {beta, "alpha"}] do
      spawn(fn ->
        # Over the send mark (D27) a send is refused rather than made to wait;
        # a caller backs off and sends again.
        for i <- 1..count, do: send_until_taken(from, to, %{"i" => i, "pad" => pad})
        Kernel.send(me, {:sent, to})
      end)
    end

    results =
      for _ <- 1..4 do
        receive do
          m -> m
        after
          150_000 -> :timeout
        end
      end

    assert {:a, count} in results, "link wedged: #{inspect(results)}"
    assert {:b, count} in results, "link wedged: #{inspect(results)}"

    assert {:sent, "alpha"} in results and {:sent, "beta"} in results,
           "a sender never finished: #{inspect(results)}"
  end

  # Stopping a node delivers what is already queued -- the shutdown bye last --
  # before the socket goes. The peer reads nothing until after the stop, and
  # enough is sent first to back the socket up, so frames are provably still in
  # the writer's queue at that moment.
  test "a close delivers what is queued first", ctx do
    node = start_node_unmarked(ctx, "self")
    {sock, session} = handshake(ctx, node, "peer")
    w = writer_of(node, "peer")
    pad = String.duplicate("y", 20_000)
    for i <- 1..200, do: Node.send(node, "peer", %{"i" => i, "pad" => pad})
    Process.sleep(200)
    {:message_queue_len, backlog} = Process.info(w, :message_queue_len)
    assert backlog > 1, "nothing was still queued at close (#{backlog}); the test proves nothing"
    Node.stop(node)

    {seen, bye} = read_all(sock, session, [], nil)

    assert seen == Enum.to_list(1..200),
           "queued frames lost or reordered: #{length(seen)} arrived"

    assert bye == "shutdown"
  end

  defp read_all(sock, session, seen, bye) do
    case :gen_tcp.recv(sock, 0, 5000) do
      {:ok, line} ->
        {:ok, carrier} = JSON.decode(String.trim(line))
        {:ok, inner, session} = Transport.open(session, carrier)

        case inner do
          %{"type" => "data", "payload" => %{"i" => i}} ->
            read_all(sock, session, [i | seen], bye)

          %{"type" => "bye", "reason" => r} ->
            read_all(sock, session, seen, bye || r)

          _ ->
            read_all(sock, session, seen, bye)
        end

      {:error, :closed} ->
        {Enum.reverse(seen), bye}
    end
  end

  # The flush is bounded: a peer that never reads cannot keep a closed link's
  # socket open (and its writer alive) past the deadline. Both are asserted: the
  # writer's exit alone once passed while the socket lived on in the runtime,
  # its unsent bytes queued, for as long as the peer stayed connected (D45).
  test "a close gives up on a peer that never reads", ctx do
    node = start_node_unmarked(ctx, "self")
    {sock, _session} = handshake(ctx, node, "peer")
    link_sock = link_socket(sock)

    w = writer_of(node, "peer")
    ref = Process.monitor(w)
    pad = String.duplicate("y", 20_000)
    for i <- 1..300, do: Node.send(node, "peer", %{"i" => i, "pad" => pad})
    Process.sleep(200)
    start = System.monotonic_time(:millisecond)
    Node.stop(node)

    receive do
      {:DOWN, ^ref, :process, _, _} ->
        took = System.monotonic_time(:millisecond) - start
        assert took >= 4500, "gave up after #{took} ms, before the deadline"
    after
      8000 -> flunk("writer still alive 8 s after close; the flush deadline did not fire")
    end

    # The peer is still connected and still not reading: only the node can end
    # this socket, and it must have.
    gone = Enum.any?(1..50, fn _ -> Port.info(link_sock) == nil or (Process.sleep(20) && false) end)
    assert gone, "the link's socket outlived its writer by 1 s, #{inspect(:erlang.port_info(link_sock, :queue_size))} still queued"
  end

  # A link told to close at once (displaced by a reconnect, or losing a dial
  # tiebreak) has nothing worth delivering, so its socket must go at once too,
  # not linger in the runtime behind a peer that never reads (D45).
  test "a link closed at once does not keep its socket behind a peer that never reads", ctx do
    node = start_node_unmarked(ctx, "self")
    {sock, _session} = handshake(ctx, node, "peer")
    link_sock = link_socket(sock)

    %{pid: link} = :sys.get_state(node).links["peer"]
    pad = String.duplicate("y", 20_000)
    for i <- 1..300, do: Node.send(node, "peer", %{"i" => i, "pad" => pad})
    Process.sleep(200)
    # The precondition: bytes are stuck behind the peer.
    assert {:queue_size, q} = :erlang.port_info(link_sock, :queue_size)
    assert q > 0, "nothing was queued behind the peer, so this run proves nothing"

    Kernel.send(link, :close)
    gone = Enum.any?(1..50, fn _ -> Port.info(link_sock) == nil or (Process.sleep(20) && false) end)
    assert gone, "the closed link's socket was still open 1 s later, #{inspect(:erlang.port_info(link_sock, :queue_size))} still queued"
    :gen_tcp.close(sock)
  end
end
