defmodule Bonemesh.HwmTest do
  # The send mark (protocol.md §7, defect D27): a link's unwritten backlog is
  # bounded by refusing whole messages at the door, never by making a send wait
  # (D26), and a refused message is queued whole or not at all.
  #
  # A stuck link here is a real BMX peer over a raw socket whose node-side
  # writer process is suspended: nothing it is handed is written, so every
  # hand-off stays counted. That is exactly the state the mark exists for, made
  # deterministic. The count lives in the link's :atomics ref, read straight off
  # the node's state.
  #
  # What these tests do NOT prove: that two real nodes under load settle at the
  # mark. The flood test in sendlock_test.exs carries that.
  use ExUnit.Case, async: false

  alias Bonemesh.{Cert, Chunk, Crypto, Frame, Handshake, Message, Node, Transport}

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

  # Starts a node with the given tunables in the environment for its init only.
  defp start_node(ctx, label, env) do
    for {k, v} <- env, do: System.put_env(k, v)
    {cert, pub, priv} = cert(ctx, label)

    {:ok, node} =
      try do
        Node.start_link(
          label: label,
          mesh: @mesh,
          root_public: ctx.root_pub,
          cert: cert,
          id_public: pub,
          id_private: priv,
          port: 0
        )
      after
        for {k, _} <- env, do: System.delete_env(k)
      end

    on_exit(fn ->
      try do
        if Process.alive?(node), do: Node.stop(node)
      catch
        :exit, _ -> :ok
      end
    end)

    node
  end

  defp wait_until(f, ms) do
    deadline = System.monotonic_time(:millisecond) + ms
    do_wait(f, deadline)
  end

  defp do_wait(f, deadline) do
    cond do
      f.() -> :ok
      System.monotonic_time(:millisecond) > deadline -> flunk("condition never held")
      true -> Process.sleep(10) && do_wait(f, deadline)
    end
  end

  # A real BMX initiator over a raw socket.
  defp handshake(ctx, node, label) do
    {cert, pub, priv} = cert(ctx, label)
    now = System.system_time(:second)

    {:ok, sock} =
      :gen_tcp.connect(
        {127, 0, 0, 1},
        Node.port(node),
        [:binary, {:packet, :line}, {:active, false}, {:packet_size, 400_000}, {:buffer, 400_000}]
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

  defp writer_of(node, label) do
    %{pid: link} = :sys.get_state(node).links[label]
    Kernel.send(link, {:writer_pid, self()})

    receive do
      {:writer_pid, w} -> w
    after
      2000 -> flunk("the link never named its writer")
    end
  end

  # A link to label whose writer writes nothing until resumed.
  defp stuck_link(ctx, node, label) do
    {sock, session} = handshake(ctx, node, label)
    w = writer_of(node, label)
    # Released automatically when the test process exits.
    :erlang.suspend_process(w)
    {sock, session, w}
  end

  defp queued(node, label), do: :atomics.get(:sys.get_state(node).links[label].queued, 1)
  defp pending(node, label), do: length(Map.get(:sys.get_state(node).pending, label, []))

  # Puts a backlog on the link so it is over a mark of 1.
  defp over_the_mark(node, label) do
    true = Node.send(node, label, %{"backlog" => true})
    b = queued(node, label)
    assert b >= 1, "precondition: the link is not over the mark (#{b} queued)"
    b
  end

  # A payload that splits into exactly k segments.
  defp multi(k) do
    p = %{"pad" => String.duplicate("x", (k - 1) * Chunk.max_segment_bytes() + 100)}
    segs = Chunk.split(String.duplicate("d", 32), "self", "peer", 16, p)
    assert length(segs) == k, "precondition: payload is #{length(segs)} segments, want #{k}"
    p
  end

  defp nak_of(reason) do
    receive do
      {:bonemesh_ack, %{"type" => "nak", "reason" => ^reason} = a} -> a
      {:bonemesh_ack, other} -> flunk("want nak{reason: #{reason}}, got #{inspect(other)}")
    after
      2000 -> flunk("no nak{reason: #{reason}} reached the ack listener")
    end
  end

  # Below the mark every segment goes, even though the first one crosses it:
  # admission is decided once per message, so a message is never split across
  # the mark.
  test "below the mark the whole message goes", ctx do
    node = start_node(ctx, "self", [{"BONEMESH_SEND_HWM_BYTES", "1"}])
    stuck_link(ctx, node, "peer")
    p = multi(3)

    assert Node.send(node, "peer", p), "a send below the mark was refused"
    assert pending(node, "peer") == 0, "segments went to the retry queue instead of the link"
    b = queued(node, "peer")
    assert b >= 2 * Chunk.max_segment_bytes(), "only #{b} bytes reached the link: the message was cut at the mark"
  end

  # At or over the mark none of the message goes to the link, all of it waits in
  # the retry queue, and the send reports false. Asserted from both sides: the
  # queue holds every segment, and the link got no byte.
  test "over the mark the whole message waits and nothing is written", ctx do
    node = start_node(ctx, "self", [{"BONEMESH_SEND_HWM_BYTES", "1"}])
    {sock, session, w} = stuck_link(ctx, node, "peer")
    over_the_mark(node, "peer")
    p = multi(3)

    refute Node.send(node, "peer", p), "a send over the mark reported it was handed to the link"
    assert pending(node, "peer") == 3, "retry queue holds #{pending(node, "peer")} segments, want all 3"

    assert handed_data(node, "peer", sock, session, w) == [%{"backlog" => true}],
           "the link took part of a message refused at the mark"
  end

  # With the mark at 0 there is no mark: 3.3.3's behaviour.
  test "a zero mark admits every send", ctx do
    node = start_node(ctx, "self", [{"BONEMESH_SEND_HWM_BYTES", "0"}])
    stuck_link(ctx, node, "peer")
    over_the_mark(node, "peer")
    assert Node.send(node, "peer", %{"x" => 1}), "a send was refused with the mark disabled"
  end

  # A message the retry queue cannot hold whole is refused at the door -- none of
  # it is queued -- and the origin hears so at once, instead of 64 segments of it
  # being kept and the rest dropped without a word.
  test "a message the queue cannot hold whole is refused and reported", ctx do
    node = start_node(ctx, "self", [{"BONEMESH_SEND_HWM_BYTES", "1"}])
    Node.add_ack_listener(node, self())
    stuck_link(ctx, node, "peer")
    over_the_mark(node, "peer")
    for i <- 1..63, do: refute(Node.send(node, "peer", %{"i" => i}))
    assert pending(node, "peer") == 63, "precondition: queue holds #{pending(node, "peer")}, want 63"

    {mid, false} = Node.send_mid(node, "peer", multi(2))
    assert pending(node, "peer") == 63, "part of a message the queue could not hold whole was kept"
    assert nak_of("queue-full")["mid"] == mid
  end

  # The link-dead path takes the same rule: segments that could not be handed to
  # the next hop are queued as one unit, or none of them is. Here the route
  # names a neighbor with no live link, so every hand-off fails.
  test "a link that fails during the send queues the rest as one unit", ctx do
    node = start_node(ctx, "self", [])
    Node.add_ack_listener(node, self())

    :sys.replace_state(node, fn s ->
      %{s | routing: Bonemesh.Routing.observe_neighbor(s.routing, "ghost", 1)}
    end)

    for i <- 1..63, do: refute(Node.send(node, "ghost", %{"i" => i}))
    assert pending(node, "ghost") == 63
    refute Node.send(node, "ghost", multi(2))
    assert pending(node, "ghost") == 63, "the dead-link path queued part of a message"
    nak_of("queue-full")

    :sys.replace_state(node, fn s -> %{s | pending: %{}} end)
    refute Node.send(node, "ghost", multi(3))
    assert pending(node, "ghost") == 3, "queue holds #{pending(node, "ghost")} of a 3-segment message"
  end

  # A retry waits while its link is over the mark rather than adding to the
  # backlog it is waiting on, and goes once the backlog is written.
  test "a retry waits while its link is over the mark", ctx do
    node =
      start_node(ctx, "self", [{"BONEMESH_SEND_HWM_BYTES", "1"}, {"BONEMESH_RETRY_BASE_MS", "10"}])

    {sock, session, w} = stuck_link(ctx, node, "peer")
    over_the_mark(node, "peer")
    refute Node.send(node, "peer", %{"x" => 1})
    assert pending(node, "peer") == 1
    # Several heartbeats (1 s each) with the entry due.
    Process.sleep(2500)
    assert pending(node, "peer") == 1, "a retry was drained onto a link over the mark"
    # The heartbeat's own probes and routing were handed on meanwhile (control
    # is never held back), so the count rose; what must not have been handed on
    # is data. Read back exactly the bytes counted while over the mark.
    held = queued(node, "peer")
    :erlang.resume_process(w)

    data =
      read_bytes(sock, held, [])
      |> Enum.map_reduce(session, fn l, s ->
        {:ok, c} = JSON.decode(String.trim(l))
        {:ok, inner, s} = Transport.open(s, c)
        {inner, s}
      end)
      |> elem(0)
      |> Enum.filter(&(&1["type"] == "data"))
      |> Enum.map(& &1["payload"])

    assert data == [%{"backlog" => true}], "a retry wrote to a link over the mark: #{inspect(data)}"

    wait_until(fn -> pending(node, "peer") == 0 end, 5000)
  end

  # Relayed data is held to the mark too: the relay drops the segment and tells
  # the origin which onward link was backed up. Asserted from both sides: the
  # onward link got nothing, and the origin got the nak.
  test "relayed data over the mark is dropped and naked congested", ctx do
    node = start_node(ctx, "self", [{"BONEMESH_SEND_HWM_BYTES", "1"}])
    {nsock, nsess, nw} = stuck_link(ctx, node, "next")
    {osock, osess} = handshake(ctx, node, "origin")
    over_the_mark(node, "next")

    mid = String.duplicate("e", 32)
    send_frame(osock, osess, Message.data(mid, "origin", "next", 16, %{"x" => 1}))
    nak = read_until(osock, osess, fn m -> m["type"] == "nak" end)

    assert handed_data(node, "next", nsock, nsess, nw) == [%{"backlog" => true}],
           "a relayed segment went onto a link over the mark"
    assert nak["reason"] == "congested" and nak["mid"] == mid and nak["hop"] == "next",
           "want nak{congested, hop next}, got #{inspect(nak)}"
  end

  # Below the mark a relay forwards as before (the control for the test above).
  test "relayed data below the mark is forwarded", ctx do
    node = start_node(ctx, "self", [])
    stuck_link(ctx, node, "next")
    {osock, osess} = handshake(ctx, node, "origin")
    send_frame(osock, osess, Message.data(String.duplicate("f", 32), "origin", "next", 16, %{"x" => 1}))
    wait_until(fn -> queued(node, "next") > 0 end, 2000)
  end

  # Control frames bypass the mark, so a link over it still carries the echoes,
  # acks and routing its peer is waiting on (D26). A probe from the peer is
  # answered with an echo handed to the link despite the backlog.
  test "control frames bypass the mark", ctx do
    node = start_node(ctx, "self", [{"BONEMESH_SEND_HWM_BYTES", "1"}])
    {sock, session, w} = stuck_link(ctx, node, "peer")
    over_the_mark(node, "peer")
    token = 424_242
    send_frame(sock, session, Message.probe(token))
    Process.sleep(100)

    assert Enum.any?(handed(node, "peer", sock, session, w), &(&1 == Message.echo(token))),
           "the echo of a probe was held back by the send mark"
  end

  # The count falls as bytes are written, so a link that drains is admitted
  # again: a mark that only ever rose would refuse a healthy link for good.
  test "the mark clears as the backlog is written", ctx do
    node = start_node(ctx, "self", [{"BONEMESH_SEND_HWM_BYTES", "1"}])
    {_sock, _session, w} = stuck_link(ctx, node, "peer")
    over_the_mark(node, "peer")
    :erlang.resume_process(w)
    wait_until(fn -> queued(node, "peer") == 0 end, 2000)
    assert Node.send(node, "peer", %{"x" => 2}), "a drained link was refused"
  end

  # The mark is measured in bytes on the wire: a frame is counted at its
  # sealed, encoded size, the same bytes the writer later puts on the socket.
  # Asserted from both sides: what one send added to the count is the size of
  # the data line the peer then reads, and everything counted is what arrives.
  test "a frame is counted at its encoded size on the wire", ctx do
    node = start_node(ctx, "self", [])
    {sock, session, w} = stuck_link(ctx, node, "peer")
    b = settled(node, "peer")
    assert Node.send(node, "peer", %{"k" => String.duplicate("v", 5000)})
    c1 = settled(node, "peer")
    # Hold the writer across a heartbeat, so the node's own probe and routing
    # frames are in the backlog too: they are counted at their size on the
    # wire like any other frame (they are only exempt from refusal).
    Process.sleep(1200)
    c = settled(node, "peer")
    :erlang.resume_process(w)

    lines = read_bytes(sock, c, [])
    assert Enum.sum(Enum.map(lines, &byte_size/1)) == c, "the count is not the bytes written"

    kinds =
      lines
      |> Enum.map_reduce(session, fn l, s ->
        {:ok, x} = JSON.decode(String.trim(l))
        {:ok, inner, s} = Transport.open(s, x)
        {inner["type"], s}
      end)
      |> elem(0)

    assert "probe" in kinds, "precondition: no heartbeat frame was held in the backlog (#{inspect(kinds)})"

    [data] =
      for l <- lines,
          {:ok, carrier} = JSON.decode(String.trim(l)),
          {:ok, inner, _} = Transport.open(advance(session, lines, l), carrier),
          inner["type"] == "data",
          do: l

    assert c1 - b == byte_size(data),
           "one send added #{c1 - b} to the count; its frame is #{byte_size(data)} bytes"
  end

  # The data payloads handed to a stuck link so far, read off the wire: resumes
  # its writer and reads back exactly the bytes counted. Heartbeat control
  # frames may be among them (never held back); only data is returned.
  defp handed_data(node, label, sock, session, w) do
    handed(node, label, sock, session, w)
    |> Enum.filter(&(&1["type"] == "data"))
    |> Enum.map(& &1["payload"])
  end

  # Every inner message handed to a stuck link so far, read off the wire.
  defp handed(node, label, sock, session, w) do
    held = settled(node, label)
    :erlang.resume_process(w)

    read_bytes(sock, held, [])
    |> Enum.map_reduce(session, fn l, s ->
      {:ok, c} = JSON.decode(String.trim(l))
      {:ok, inner, s} = Transport.open(s, c)
      {inner, s}
    end)
    |> elem(0)
  end

  # The count once the link has sealed everything handed to it.
  defp settled(node, label) do
    Process.sleep(100)
    queued(node, label)
  end

  defp read_bytes(_sock, want, acc) when want <= 0, do: Enum.reverse(acc)

  defp read_bytes(sock, want, acc) do
    {:ok, line} = :gen_tcp.recv(sock, 0, 3000)
    read_bytes(sock, want - byte_size(line), [line | acc])
  end

  # The receive session as it stands just before line l (frames open in order).
  defp advance(session, lines, l) do
    Enum.reduce_while(lines, session, fn x, s ->
      if x == l do
        {:halt, s}
      else
        {:ok, c} = JSON.decode(String.trim(x))
        {:ok, _, s} = Transport.open(s, c)
        {:cont, s}
      end
    end)
  end

  test "the send mark is read from the environment with a pinned default", ctx do
    assert :sys.get_state(start_node(ctx, "a", [])).tun.send_hwm == 1_048_576
    assert :sys.get_state(start_node(ctx, "b", [{"BONEMESH_SEND_HWM_BYTES", "4096"}])).tun.send_hwm == 4096
    assert :sys.get_state(start_node(ctx, "c", [{"BONEMESH_SEND_HWM_BYTES", "4k"}])).tun.send_hwm == 1_048_576
  end

  # Seals one frame from the raw peer and writes it, threading the session via
  # the process dictionary (the peer's send seq must advance).
  defp send_frame(sock, session, inner) do
    s = Process.get({:sess, sock}, session)
    {carrier, s} = Transport.seal(s, inner)
    Process.put({:sess, sock}, s)
    :ok = :gen_tcp.send(sock, Frame.encode(carrier))
  end

  defp read_until(sock, session, pred) do
    s = Process.get({:rsess, sock}, session)

    case :gen_tcp.recv(sock, 0, 3000) do
      {:ok, line} ->
        {:ok, carrier} = JSON.decode(String.trim(line))
        {:ok, inner, s} = Transport.open(s, carrier)
        Process.put({:rsess, sock}, s)
        if pred.(inner), do: inner, else: read_until(sock, s, pred)

      {:error, e} ->
        flunk("the origin was not told its relayed message was dropped (#{inspect(e)})")
    end
  end
end
