defmodule Bonemesh.Node do
  @moduledoc """
  A BoneMesh v3 mesh node (protocol.md §3): the facade tying the handshake,
  transport, message, and routing layers together over TCP. A node holds one
  authenticated, encrypted session per neighbor (each owned by a link process),
  delivers messages addressed to itself to its listeners, relays the rest toward
  the next hop, and runs a heartbeat that probes neighbors for RTT and advertises
  reachability.

  Wire-compatible with the Java reference: an Elixir node and a Java node
  interoperate.
  """

  use GenServer

  alias Bonemesh.{Chunk, Frame, Handshake, Message, Reassembler, Routing, Transport}

  @heartbeat_ms 1000
  @dedup_cap 4096

  # --- Public API ---

  @doc """
  Starts a node. `opts` requires :label, :mesh, :root_public, :cert,
  :id_public, :id_private; :port defaults to 0 (ephemeral).

  :listen_host is the literal address to listen on, as a string, charlist or
  address tuple (protocol.md §3.1). Unset, the node listens on `::` with
  IPV6_V6ONLY off, so one socket takes IPv6 and IPv4 peers, and falls back to
  `0.0.0.0` only if the host has no IPv6. An address given here is bound as
  given or the start fails with `{:error, {:listen, reason}}`; it never falls
  back. A name, or any text that is not a literal IP address, is refused with
  `{:error, {:listen, {:listen_host_not_a_literal_ip_address, host}}}`, never
  resolved. The empty string means unset.
  """
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts)

  @doc "The port the node listens on."
  def port(node), do: GenServer.call(node, :port)

  @doc "Registers a listener pid; it receives `{:bonemesh_data, payload}`."
  def add_listener(node, pid), do: GenServer.cast(node, {:add_listener, pid})

  @doc "Dials a peer and completes the handshake as initiator. Returns `{:ok, label}`."
  def connect(node, host, port), do: GenServer.call(node, {:connect, host, port}, 15_000)

  @doc """
  Sends an application payload toward `to`. Returns true if the whole message
  was handed to a next hop now; false if it was queued for retry (no route yet,
  or the link over the send mark) or refused.

  With retry disabled (`BONEMESH_RETRY_MAX_MS=0`) there is no queue, so false is
  the whole answer: no nak and no later delivery follow it -- neither
  "queue-full" nor "expired" is ever synthesized for that message.
  """
  def send(node, to, payload), do: GenServer.call(node, {:send, to, payload})

  @doc """
  Sends like `send/3` but returns `{mid, ok}`: the message id, for correlating
  the ack/nak delivered to an ack listener, together with `send/3`'s answer
  (protocol.md §6, 3.4.0). Both halves come back in every case -- handed on,
  queued for retry, refused, or over a §0 bound. The flag matters most with
  retry disabled, where a message that did not go gets no nak naming this id.

  Until 3.4.0 this returned `{:ok, mid}` whether or not the message went.
  """
  def send_mid(node, to, payload), do: GenServer.call(node, {:send_mid, to, payload})

  # Sends with an explicit initial TTL (used by tests to force a relay NAK).
  # Not API: a test seam for forcing a relay to exhaust the hop limit and emit a NAK.
  # @doc false is Elixir's marker for a function that is reachable but not part of the
  # public surface -- the Java port has the same method package-private, which is the
  # same intent in a language that can enforce it (decision #23).
  @doc false
  def send_with_ttl(node, to, payload, ttl),
    do: GenServer.call(node, {:send_with_ttl, to, payload, ttl})

  @doc "Registers a pid to receive `{:bonemesh_ack, inner}` for ack/nak addressed here."
  def add_ack_listener(node, pid), do: GenServer.cast(node, {:add_ack_listener, pid})

  @doc "A snapshot of the routing table: destination => next-hop label."
  def routes(node), do: GenServer.call(node, :routes)

  @doc """
  Sends an application payload to every reachable label except this node's own
  (protocol.md §6).

  Targets are every peer with a live session plus every destination with a next hop,
  compared case-insensitively so one peer is never targeted twice. This is not a
  message type: each destination gets its own ordinary data send with its own message
  id, which dedup and ack correlation both require — a shared id would have the first
  relay suppress every other copy, and an ack names only an id.

  Excluding this node's own label is the D5 fix, and so is including direct session
  peers: the v2 implementation iterated indirect routes only and could list itself
  among them.

  Returns how many destinations the message was handed to a next hop for.
  """
  def broadcast(node, payload), do: GenServer.call(node, {:broadcast, payload})

  @doc "Per-neighbor session info: peer => %{epoch, th} (interop --sessions)."
  def session_info(node), do: GenServer.call(node, :session_info)

  @doc "Stops the node."
  def stop(node), do: GenServer.stop(node)

  # --- GenServer ---

  @impl true
  def terminate(_reason, s) do
    # Say goodbye before closing (protocol.md §8, reason "shutdown"), so a peer learns
    # the close was deliberate instead of waiting out its probe timeout, and then stop
    # the link processes.
    #
    # There was no terminate/2 at all before 3.3.0. The listening socket is owned by
    # this process and so closed on exit, but the link processes are plain spawns: they
    # are not linked, so nothing reaped them and a stopped node left one running per
    # peer. The other six close their links on kill.
    # Two messages per link, in order: the link process seals and writes the bye, then
    # closes its socket and exits. It owns the socket, so it is the only process that
    # can order those two correctly.
    #
    # The first version of this slept 50 ms between the bye and a Process.exit, to
    # "give the writes a moment". That was both unnecessary and harmful: a node started
    # with start_link is linked to whatever started it, so a 50 ms terminate widened
    # the window in which that starter's own :shutdown reaches the node mid-teardown --
    # the node then dies with :shutdown instead of exiting :normal, and GenServer.stop
    # reports shutdown. It reproduced roughly one run in eight. Handing both messages
    # to the process that owns the socket needs no sleep and no kill.
    for {_peer, e} <- s.links do
      Kernel.send(e.pid, {:send, Message.bye("shutdown"), 0})
      Kernel.send(e.pid, :close_after_flush)
    end

    :ok
  end

  @impl true
  def init(opts) do
    case open_listener(Keyword.get(opts, :port, 0), Keyword.get(opts, :listen_host)) do
      {:ok, listen} -> init_listening(opts, listen)
      {:error, reason} -> {:stop, {:listen, reason}}
    end
  end

  defp init_listening(opts, listen) do
    label = Keyword.fetch!(opts, :label)
    {:ok, port} = :inet.port(listen)

    state = %{
      label: label,
      mesh: Keyword.fetch!(opts, :mesh),
      root_public: Keyword.fetch!(opts, :root_public),
      cert: Keyword.fetch!(opts, :cert),
      id_public: Keyword.fetch!(opts, :id_public),
      id_private: Keyword.fetch!(opts, :id_private),
      listen: listen,
      port: port,
      # The :keylog option overrides BONEMESH_KEYLOG, and it is kept under decision
      # #23's carve-out rather than removed as 1-of-7 surface: the BEAM runs many
      # nodes inside one OS process, so two nodes in one test cannot each have their
      # own value of an environment variable. That is the language forcing a knob,
      # which is exactly what the carve-out covers -- the same reason PHP keeps
      # serve(). Python's suite gets the same effect with monkeypatch.setenv before
      # each spawn, which works only because it starts nodes one at a time.
      # (lets two in-process nodes write
      # to distinct files in tests).
      tun: %{load_tunables() | keylog_path: Keyword.get(opts, :keylog, load_tunables().keylog_path)},
      routing: Routing.new(label),
      # links: downcased label => %{pid, initiator, established_at,
      # last_inbound, last_data} (protocol.md §3 — the tiebreak/liveness/idle
      # features need who initiated each link and when it last carried traffic).
      links: %{},
      # pending: dest => [%{inner, enqueued_at, next_at, delay}] — origin data
      # messages awaiting bounded retry when their destination is not routable
      # yet (F2, protocol.md §7).
      pending: %{},
      dedup: {MapSet.new(), :queue.new()},
      reassembler: Reassembler.new(),
      listeners: [],
      ack_listeners: []
    }

    config = Map.take(state, [:mesh, :root_public, :cert, :id_public, :id_private, :tun])
    me = self()
    spawn_link(fn -> accept_loop(listen, me, config) end)
    :timer.send_interval(@heartbeat_ms, :heartbeat)
    {:ok, state}
  end

  @impl true
  def handle_call(:port, _from, s), do: {:reply, s.port, s}

  def handle_call(:routes, _from, s) do
    table = for dest <- Map.keys(s.routing.routes), into: %{}, do: {dest, Routing.next_hop(s.routing, dest)}
    {:reply, table, s}
  end

  def handle_call(:session_info, _from, s) do
    info = for {peer, e} <- s.links, into: %{}, do: {peer, %{"epoch" => e.rekey_epoch, "th" => e.th}}
    {:reply, info, s}
  end

  def handle_call({:connect, host, port}, _from, s) do
    case dial(host, port, s) do
      {:ok, peer, socket, session} ->
        {:reply, {:ok, peer}, register_link(s, peer, socket, session)}

      {:error, reason} ->
        {:reply, {:error, reason}, s}
    end
  end

  def handle_call({:send, to, payload}, _from, s) do
    {ok, _mid, s} = do_send(s, to, payload)
    {:reply, ok, s}
  end

  def handle_call({:broadcast, payload}, _from, s) do
    # Live session peers (keys are already downcased) union routed destinations,
    # minus this node's own label (D5). Sorted so the order is deterministic.
    targets =
      s.links
      |> Map.keys()
      |> Enum.concat(Map.keys(s.routing.routes))
      |> Enum.map(&String.downcase/1)
      |> Enum.uniq()
      # Defence in depth, and honestly labelled: learn_route's first guard already
      # makes a route to ourselves impossible, and a session peer's label comes from
      # its certificate, so this line's condition cannot be reached from either
      # source. Kept because D5 was exactly this bug and the guard it duplicates
      # lives in another module -- but no broadcast test can distinguish it. What
      # pins D5 is routing's "no route is ever installed to ourselves", which IS
      # mutation-caught.
      |> List.delete(String.downcase(s.label))
      |> Enum.sort()

    {handed, s} =
      Enum.reduce(targets, {0, s}, fn to, {n, st} ->
        {ok, _mid, st} = do_send(st, to, payload)
        {if(ok, do: n + 1, else: n), st}
      end)

    {:reply, handed, s}
  end

  def handle_call({:send_mid, to, payload}, _from, s) do
    # The id comes back in every case, with send's answer beside it (protocol.md §6,
    # 3.4.0). A queued message still needs its id: its lifetime can expire into a
    # synthesized nak{reason: "expired"} naming it. And the flag is the only answer
    # a caller gets with retry disabled, where no nak follows a message that did
    # not go.
    {ok, mid, s} = do_send(s, to, payload)
    {:reply, {mid, ok}, s}
  end

  def handle_call({:send_with_ttl, to, payload, ttl}, _from, s) do
    mid = Message.new_mid()
    {ok, s} = forward(s, Message.data(mid, s.label, to, ttl, payload))
    {:reply, (if ok, do: {:ok, mid}, else: :error), s}
  end

  @impl true
  def handle_cast({:add_listener, pid}, s), do: {:noreply, %{s | listeners: [pid | s.listeners]}}

  def handle_cast({:add_ack_listener, pid}, s),
    do: {:noreply, %{s | ack_listeners: [pid | s.ack_listeners]}}

  def handle_cast({:link_up, peer, pid, queued}, s), do: {:noreply, register_link_pid(s, peer, pid, false, queued)}

  # A link reports its rekey epoch advanced (F5); record it on the link entry so
  # tests and operators can observe rekeys. Pid-guarded against a stale link.
  def handle_cast({:link_th, peer, pid, th}, s) do
    key = String.downcase(peer)

    case s.links[key] do
      %{pid: ^pid} = e -> {:noreply, %{s | links: Map.put(s.links, key, %{e | th: th})}}
      _ -> {:noreply, s}
    end
  end

  def handle_cast({:rekey_epoch, peer, pid, epoch}, s) do
    key = String.downcase(peer)

    case s.links[key] do
      %{pid: ^pid} = e -> {:noreply, %{s | links: Map.put(s.links, key, %{e | rekey_epoch: epoch})}}
      _ -> {:noreply, s}
    end
  end

  # An inbound frame proves the peer alive; stamp the link's liveness clock
  # (and its data clock if it was a data frame) — but only if the frame came
  # from the link that is currently registered for this peer.
  def handle_cast({:inbound, peer, pid, inner}, s) do
    key = String.downcase(peer)
    now = System.system_time(:millisecond)

    s =
      case s.links[key] do
        %{pid: ^pid} = e ->
          e = %{e | last_inbound: now}
          e = if inner["type"] == "data", do: %{e | last_data: now}, else: e
          %{s | links: Map.put(s.links, key, e)}

        _ ->
          s
      end

    # F4: a peer's graceful close tears down that link (pid-guarded), no reply.
    if inner["type"] == "bye" do
      {:noreply, teardown(s, key, pid)}
    else
      {:noreply, handle_inner(s, peer, inner)}
    end
  end

  # Withdraw routes on a link's death only if it is still the current link for
  # its peer — a reconnect may have replaced it, and a stale link's death must
  # not withdraw the live link's routes.
  def handle_cast({:link_down, peer, pid}, s) do
    key = String.downcase(peer)

    case s.links[key] do
      %{pid: ^pid} ->
        {:noreply,
         %{s | links: Map.delete(s.links, key), routing: Routing.remove_neighbor(s.routing, peer)}}

      _ ->
        {:noreply, s}
    end
  end

  @impl true
  def handle_info(:heartbeat, s) do
    now = System.system_time(:millisecond)
    s = Enum.reduce(Map.to_list(s.links), s, fn {label, link}, acc -> sweep_link(acc, now, label, link) end)
    s = drain_retries(s, now)
    {:noreply, s}
  end

  def handle_info(_msg, s), do: {:noreply, s}

  # Once-per-heartbeat maintenance for one link: tear it down if probe-timeout
  # dead (F3) or data-idle past the idle timeout (F4, disabled at idle_ms==0),
  # otherwise send it a probe and a route advertisement.
  defp sweep_link(s, now, label, %{pid: pid} = link) do
    cond do
      now - link.last_inbound > s.tun.probe_timeout_ms ->
        teardown(s, label, pid)

      s.tun.idle_ms > 0 and now - link.last_data > s.tun.idle_ms ->
        Kernel.send(pid, {:send, Message.bye("idle"), 0})
        teardown(s, label, pid)

      true ->
        Kernel.send(pid, {:send, Message.probe(now), 0})
        Kernel.send(pid, {:send, Message.disco(Routing.advertise_to(s.routing, label)), 0})
        # F5: nudge the link to consider a rekey (only an initiator link acts).
        Kernel.send(pid, :maybe_rekey)
        s
    end
  end

  # Tears down a link: closes its process and withdraws its routes, but only if
  # it is still the registered link for its peer (pid-guarded against a
  # concurrent replacement).
  defp teardown(s, key, pid) do
    case s.links[key] do
      %{pid: ^pid} ->
        # Deliver whatever is already queued (the idle bye, most often) first.
        Kernel.send(pid, :close_after_flush)
        %{s | links: Map.delete(s.links, key), routing: Routing.remove_neighbor(s.routing, key)}

      _ ->
        s
    end
  end

  # --- Internals ---

  defp handle_inner(s, _peer, %{"type" => "data"} = m) do
    chunk_index = get_in(m, ["chunk", "i"]) || -1
    # Type-prefixed dedup key so a relayed ack/nak carrying the same mid as the
    # data it answers does not collide with it (protocol.md §7).
    key = "d:" <> m["mid"] <> ":" <> Integer.to_string(chunk_index)

    if seen?(s.dedup, key) do
      s
    else
      s = %{s | dedup: remember(s.dedup, key)}
      route_data(s, m)
    end
  end

  defp handle_inner(s, _peer, %{"type" => "ack"} = m), do: handle_control(s, m, "a:")
  defp handle_inner(s, _peer, %{"type" => "nak"} = m), do: handle_control(s, m, "n:")

  defp handle_inner(s, peer, %{"type" => "probe", "token" => token}) do
    send_to_link(s, peer, Message.echo(token))
    s
  end

  defp handle_inner(s, peer, %{"type" => "echo", "token" => token}) do
    rtt = max(0, System.system_time(:millisecond) - token)
    %{s | routing: Routing.observe_neighbor(s.routing, peer, rtt)}
  end

  defp handle_inner(s, peer, %{"type" => "disco", "routes" => routes}) do
    routing =
      Enum.reduce(routes, s.routing, fn {dest, cost}, r -> Routing.learn_route(r, dest, peer, cost) end)

    %{s | routing: routing}
  end

  defp handle_inner(s, _peer, _other), do: s

  defp route_data(s, m) do
    if String.downcase(m["to"]) == String.downcase(s.label) do
      case Reassembler.offer(s.reassembler, m, System.system_time(:millisecond)) do
        {:complete, payload, acc} ->
          for pid <- s.listeners, do: Kernel.send(pid, {:bonemesh_data, payload})
          s = %{s | reassembler: acc}
          # F6: acknowledge receipt back toward the origin -- once, when the whole
          # message is reassembled, never per segment (§6.1, Ack).
          from = m["from"]

          if is_binary(from) and String.downcase(from) != String.downcase(s.label) do
            route_control(s, Message.ack_to(m["mid"], s.label, from, Message.default_ttl()))
          else
            s
          end

        {:incomplete, acc} ->
          %{s | reassembler: acc}
      end
    else
      ttl = m["ttl"] - 1
      origin = m["from"]
      next = Routing.next_hop(s.routing, m["to"])

      cond do
        # F6/D4: the relay that dropped it names itself as the failing hop.
        ttl <= 0 ->
          emit_nak_hop(s, m["mid"], origin, s.label, "ttl")

        next == nil ->
          emit_nak_hop(s, m["mid"], origin, s.label, "no-route")

        # Relayed data is held to the same send mark as the origin's (D27):
        # without it the bound held at the sender and not one hop on. The
        # segment is dropped here and the origin told which onward link is
        # backed up; the receiver sweeps the partial (chunk timeout).
        over_mark?(s, next) ->
          emit_nak_hop(s, m["mid"], origin, next, "congested")

        true ->
          {sent, s} = forward(s, Map.put(m, "ttl", ttl))
          # A dead next-hop link is named as the failing hop (F2/D4).
          if sent, do: s, else: emit_nak_hop(s, m["mid"], origin, next, "link-dead")
      end
    end
  end

  # Delivers or relays a freshly-arrived payload; builds the mid and threads
  # state. Returns {routed?, mid, state}.
  defp do_send(s, to, payload) do
    mid = Message.new_mid()
    # Over a §0 bound means no conforming destination would reassemble it, so the
    # caller is told locally rather than the mesh carrying a message that cannot
    # arrive (§6.1, Bounds).
    case safe_split(mid, s.label, to, Message.default_ttl(), payload) do
      :error -> {false, mid, s}
      {:ok, msgs} -> admit(s, to, mid, msgs)
    end
  end

  # The send mark (protocol.md §7, D27) is decided once per MESSAGE, before any
  # segment is handed on: while the next hop's link already holds the mark's
  # worth of unwritten bytes, none of the message goes to it -- the whole message
  # waits in the retry queue instead (or, with no room for all of it, nothing is
  # queued and the origin is told) -- and the send reports false. A send never
  # waits, and a message is never split across the mark: below it the whole
  # message goes, so a link runs over the mark by at most one message.
  defp admit(s, to, mid, msgs) do
    next = Routing.next_hop(s.routing, to)

    if next == nil or over_mark?(s, next) do
      {false, mid, enqueue_retry_all(s, to, msgs)}
    else
      do_send_segments(s, mid, msgs)
    end
  end

  # over_mark? reports whether the link to label holds the send mark's worth of
  # unwritten bytes. No mark (0) and no link are both "not over".
  defp over_mark?(s, label) do
    case s.links[String.downcase(label)] do
      %{queued: q} when s.tun.send_hwm > 0 -> :atomics.get(q, 1) >= s.tun.send_hwm
      _ -> false
    end
  end

  defp safe_split(mid, label, to, ttl, payload) do
    {:ok, Chunk.split(mid, label, to, ttl, payload)}
  rescue
    ArgumentError -> :error
  end

  defp do_send_segments(s, mid, msgs) do
    {failed, s} =
      Enum.reduce(msgs, {[], s}, fn m, {acc, st} ->
        {sent, st} = forward(st, m)
        {if(sent, do: acc, else: [m | acc]), st}
      end)

    # F2: the segments that could not be handed to a next hop are queued for
    # retry as one unit -- all of them or none (D27).
    case Enum.reverse(failed) do
      [] -> {true, mid, s}
      [first | _] = rest -> {false, mid, enqueue_retry_all(s, first["to"], rest)}
    end
  end

  # The retry queue's bound per destination, counted in segments.
  @retry_queue_max 64

  # enqueue_retry_all queues every segment of one message for retry, or none of
  # them: a message the queue cannot hold whole is refused at the door rather
  # than kept in part, which the receiver could not tell from one still arriving
  # (D27). A refusal is not silent: the ack listeners get a synthesized
  # nak{reason:"queue-full"} (never on the wire), as they get "expired" when a
  # queued message runs out of lifetime. A no-op when retry is disabled
  # (retry_max_ms == 0).
  defp enqueue_retry_all(s, to, msgs) do
    key = String.downcase(to)
    q = Map.get(s.pending, key, [])

    cond do
      s.tun.retry_max_ms <= 0 or msgs == [] ->
        s

      length(q) + length(msgs) > @retry_queue_max ->
        deliver_ack(s, local_nak(s, hd(msgs), "queue-full"))

      true ->
        now = System.system_time(:millisecond)

        entries =
          for m <- msgs,
              do: %{inner: m, enqueued_at: now, next_at: now + s.tun.retry_base_ms, delay: s.tun.retry_base_ms}

        %{s | pending: Map.put(s.pending, key, q ++ entries)}
    end
  end

  # drain_retries re-attempts due pending sends once per heartbeat: a landed
  # message is dropped, a still-stuck one backs off (delay doubles to the cap),
  # and one past its lifetime is dropped and reported to the origin's ack
  # listeners as a synthesized nak{reason:"expired"} (never on the wire).
  defp drain_retries(s, now) do
    Enum.reduce(s.pending, s, fn {dest, q}, acc ->
      {kept, acc} =
        Enum.reduce(q, {[], acc}, fn e, {keep, st} ->
          if now < e.next_at do
            {[e | keep], st}
          else
            # A retry is a caller's send too, so it waits while its link is over
            # the mark (D27) rather than adding to the backlog it is waiting on.
            {sent, st} =
              case Routing.next_hop(st.routing, e.inner["to"]) do
                nil -> {false, st}
                next -> if over_mark?(st, next), do: {false, st}, else: forward(st, e.inner)
              end

            expired = now - e.enqueued_at > st.tun.retry_max_ms

            cond do
              sent ->
                {keep, st}

              expired ->
                st = deliver_ack(st, local_nak(st, e.inner, "expired"))
                {keep, st}

              true ->
                delay = min(e.delay * 2, st.tun.retry_cap_ms)
                {[%{e | delay: delay, next_at: now + delay} | keep], st}
            end
          end
        end)

      pending =
        case Enum.reverse(kept) do
          [] -> Map.delete(acc.pending, dest)
          list -> Map.put(acc.pending, dest, list)
        end

      %{acc | pending: pending}
    end)
  end

  # A nak this node reports to its own ack listeners (never on the wire).
  defp local_nak(s, inner, reason) do
    %{
      "type" => "nak",
      "mid" => inner["mid"],
      "hop" => s.label,
      "reason" => reason,
      "to" => s.label,
      "from" => s.label,
      "ttl" => Message.default_ttl()
    }
  end

  # deliver_ack hands an ack/nak addressed to this node to the ack listeners.
  defp deliver_ack(s, inner) do
    for pid <- s.ack_listeners, do: Kernel.send(pid, {:bonemesh_ack, inner})
    s
  end

  # Relays or delivers an ack/nak (routed back toward the origin like data). A
  # type-prefixed dedup key keeps a relayed ack from colliding with the data it
  # answers. ack/nak are never themselves ack'd or nak'd.
  defp handle_control(s, m, prefix) do
    key = prefix <> m["mid"]

    cond do
      seen?(s.dedup, key) ->
        s

      String.downcase(m["to"]) == String.downcase(s.label) ->
        deliver_ack(%{s | dedup: remember(s.dedup, key)}, m)

      true ->
        s = %{s | dedup: remember(s.dedup, key)}
        ttl = m["ttl"] - 1

        if ttl > 0 and Routing.next_hop(s.routing, m["to"]) != nil do
          elem(forward(s, Map.put(m, "ttl", ttl)), 1)
        else
          s
        end
    end
  end

  # emit_nak_hop sends a NAK back toward the origin naming an explicit failing
  # hop (this node for a local drop, the next-hop label for a dead onward link);
  # best-effort, dropped if unroutable (no recursion).
  defp emit_nak_hop(s, mid, origin, hop, reason) do
    if is_binary(origin) and String.downcase(origin) != String.downcase(s.label) do
      route_control(s, Message.nak(mid, s.label, origin, hop, reason, Message.default_ttl()))
    else
      s
    end
  end

  # route_control sends a freshly-built ack/nak toward its destination, dropping
  # silently if there is no route.
  defp route_control(s, m) do
    case Routing.next_hop(s.routing, m["to"]) do
      nil -> s
      next -> elem(send_to_link(s, next, m), 1)
    end
  end

  # Returns {routed?, state}: state may change because sending a data frame
  # stamps the destination link's data-activity clock (for idle teardown).
  defp forward(s, m) do
    case Routing.next_hop(s.routing, m["to"]) do
      nil -> {false, s}
      next -> send_to_link(s, next, m)
    end
  end

  defp send_to_link(s, label, inner) do
    key = String.downcase(label)

    case s.links[key] do
      nil ->
        {false, s}

      %{pid: pid, queued: q} = e ->
        # Counted at hand-off, so the next send sees this backlog with no lag:
        # the frame is not sealed yet, so its size is estimated here and the
        # link replaces the estimate with the sealed frame's real byte size
        # (D27). The mark is measured in bytes on the wire.
        w = :erlang.external_size(inner)
        :atomics.add(q, 1, w)
        Kernel.send(pid, {:send, inner, w})

        s =
          if inner["type"] == "data",
            do: %{s | links: Map.put(s.links, key, %{e | last_data: System.system_time(:millisecond)})},
            else: s

        {true, s}
    end
  end

  defp register_link(s, peer, socket, session) do
    queued = :atomics.new(1, signed: true)
    pid = start_link_process(self(), peer, socket, Transport.session(session), true, link_cfg(s), s.tun, session.h, queued)
    register_link_pid(s, peer, pid, true, queued)
  end

  # The handshake inputs a link process needs to drive a rekey (F5).
  defp link_cfg(s), do: Map.take(s, [:mesh, :root_public, :cert, :id_public, :id_private])

  # Spawns a link process, transfers socket ownership to it, and releases it.
  # The caller must currently own the socket. The process carries its own link
  # state (transport session, rekey machine, seq counters) since only it sees
  # the per-direction sequence numbers the rekey trigger reads.
  defp start_link_process(node, peer, socket, session, initiator, cfg, tun, h, queued) do
    ls = %{
      node: node,
      peer: peer,
      socket: socket,
      session: session,
      initiator: initiator,
      cfg: cfg,
      tun: tun,
      h: h,
      established_at: System.system_time(:millisecond),
      rekey_hs: nil,
      rekey_session: nil,
      rekey_started_at: 0,
      epoch: 0,
      writer: nil,
      queued: queued
    }

    pid =
      spawn(fn ->
        receive do
          :go ->
            # M5: emit the epoch-0 key-log and report the transcript-hash label.
            write_keylog(0, initiator, session.send_key, session.receive_key, h, tun.keylog_path)
            GenServer.cast(node, {:link_th, peer, self(), th_prefix(h)})
            :inet.setopts(socket, active: :once)
            link_loop(%{ls | writer: spawn(fn -> writer_loop(socket, queued) end)})
        end
      end)

    :ok = :gen_tcp.controlling_process(socket, pid)
    Kernel.send(pid, :go)
    pid
  end

  defp register_link_pid(s, peer, pid, initiator, queued) do
    key = String.downcase(peer)
    now = System.system_time(:millisecond)
    existing = s.links[key]

    # F1 simultaneous-dial tiebreak: if the two links were initiated by opposite
    # sides it is a genuine collision, and both ends deterministically keep the
    # session initiated by the lexicographically-lower label, so the pair
    # converges on one session. Same-initiator is a reconnect: last writer wins.
    keep_new =
      case existing do
        %{initiator: prev} when prev != initiator ->
          self_wins = String.downcase(s.label) < key
          initiator == self_wins

        _ ->
          true
      end

    if keep_new do
      # A reconnect (or a collision the new link won) displaces the old link:
      # tell it to close so its socket does not linger. Its {:link_down} is
      # pid-guarded, so its death cannot withdraw this new link's routes.
      case existing do
        %{pid: old} when old != pid -> Kernel.send(old, :close)
        _ -> :ok
      end

      entry = %{
        pid: pid,
        initiator: initiator,
        established_at: now,
        last_inbound: now,
        last_data: now,
        rekey_epoch: 0,
        th: "",
        queued: queued
      }

      %{s | links: Map.put(s.links, key, entry), routing: Routing.observe_neighbor(s.routing, peer, 1)}
    else
      # The new link lost the tiebreak; close it and keep the existing one.
      Kernel.send(pid, :close)
      s
    end
  end

  # A neighbor link: owns the socket + transport session, relays inbound inner
  # messages to the node, seals outbound ones on request, and drives its own
  # rekey (F5) — it is the only place the per-direction sequence counters live.
  defp link_loop(ls) do
    socket = ls.socket

    receive do
      {:tcp, ^socket, line} ->
        case safe_open(ls.session, line) do
          {:ok, inner, session} ->
            ls = %{ls | session: session}

            ls =
              if inner["type"] == "rekey" do
                # Rekey frames are handled locally (they own the session), never
                # forwarded to the node.
                handle_rekey(ls, inner)
              else
                GenServer.cast(ls.node, {:inbound, ls.peer, self(), inner})
                ls
              end

            :inet.setopts(socket, active: :once)
            link_loop(ls)

          :error ->
            # A frame that violates the transport expectation (bad JSON or a
            # seq desync) closes the connection loudly rather than being
            # swallowed — a swallowed error would wedge the link forever
            # (protocol.md §2). The node re-dials on demand.
            #
            # Say why first (protocol.md §8, reason "protocol-error"): send keys
            # and counters are per-direction, so a receive-side fault leaves this
            # end able to seal one last frame. Best effort; the close follows
            # either way.
            {carrier, _session} = Transport.seal(ls.session, Message.bye("protocol-error"))
            hand_to_writer(ls, Frame.encode(carrier), 0)
            close_after_flush(ls)
            GenServer.cast(ls.node, {:link_down, ls.peer, self()})
        end

      {:send, inner, w} ->
        # Seal here, so wire order is seal order, and hand the frame to the
        # writer rather than sending it from this process: a send that blocks on
        # a peer that has stopped reading must never stop this process reading,
        # or two such peers wedge each other for good (D26).
        {carrier, session} = Transport.seal(ls.session, inner)
        hand_to_writer(ls, Frame.encode(carrier), w)
        link_loop(%{ls | session: session})

      {:writer_pid, from} ->
        # Test seam: lets a test watch the writer's queue and its exit.
        Kernel.send(from, {:writer_pid, ls.writer})
        link_loop(ls)

      :maybe_rekey ->
        link_loop(maybe_rekey(ls))

      {:tcp_closed, ^socket} ->
        Process.exit(ls.writer, :kill)
        GenServer.cast(ls.node, {:link_down, ls.peer, self()})

      :close ->
        # Displaced by a reconnect, or lost a dial tiebreak: shut down now,
        # without withdrawing routes (the node has already handed the peer to the
        # new link) and with nothing worth delivering, so the queue is discarded
        # rather than left to the runtime behind a peer that may never read (D45).
        :inet.setopts(socket, linger: {true, 0})
        Process.exit(ls.writer, :kill)
        :gen_tcp.close(socket)

      :close_after_flush ->
        close_after_flush(ls)

      _ ->
        link_loop(ls)
    end
  end

  # maybe_rekey (F5) runs on each heartbeat nudge. It abandons a stalled pre-swap
  # handshake at the rekey timeout (keeping the old keys — the safe degrade
  # against a peer that ignores the rekey frames), and otherwise, on the session
  # initiator only, starts a fresh BMX when the frame count or session age
  # crosses the threshold.
  defp maybe_rekey(ls) do
    now = System.system_time(:millisecond)

    cond do
      ls.rekey_hs != nil ->
        if now - ls.rekey_started_at > ls.tun.rekey_timeout_ms, do: %{ls | rekey_hs: nil}, else: ls

      ls.rekey_session != nil ->
        ls

      not ls.initiator ->
        ls

      ls.session.send_seq >= ls.tun.rekey_frames or ls.session.receive_seq >= ls.tun.rekey_frames or
          now - ls.established_at >= ls.tun.rekey_ms ->
        c = ls.cfg
        hs = Handshake.initiator(c.mesh, c.root_public, System.system_time(:second), c.cert, c.id_public, c.id_private)
        {m1, hs} = Handshake.write_message1(hs)
        session = seal_send(ls.session, ls, rekey_msg(Message.new_mid(), 1, m1))
        %{ls | session: session, rekey_hs: hs, rekey_started_at: now}

      true ->
        ls
    end
  end

  # handle_rekey advances the tunneled-BMX rekey state machine (protocol.md §5 /
  # security.md §6). Because a link process handles its messages sequentially,
  # each seal-then-swap and open-then-swap is naturally atomic and ordered: a
  # side swaps its send key right after sealing its last old-key frame, and its
  # receive key right after opening the peer's.
  defp handle_rekey(ls, %{"phase" => phase, "mid" => mid} = m) do
    body = if is_binary(m["body"]), do: Base.decode64!(m["body"]), else: <<>>
    c = ls.cfg

    case phase do
      1 ->
        hs = Handshake.responder(c.mesh, c.root_public, System.system_time(:second), c.cert, c.id_public, c.id_private)

        case Handshake.read_message1_write_message2(hs, body) do
          {:ok, m2, hs} ->
            session = seal_send(ls.session, ls, rekey_msg(mid, 2, m2))
            %{ls | session: session, rekey_hs: hs, rekey_started_at: System.system_time(:millisecond)}

          {:error, _} ->
            ls
        end

      2 ->
        if ls.rekey_hs == nil do
          ls
        else
          case Handshake.read_message2_write_message3(ls.rekey_hs, body) do
            {:ok, m3, hs} ->
              new = Handshake.session(hs)
              session = seal_send(ls.session, ls, rekey_msg(mid, 3, m3))
              session = Transport.swap_send(session, new.send_key)
              %{ls | session: session, rekey_session: new, rekey_hs: nil}

            {:error, _} ->
              %{ls | rekey_hs: nil}
          end
        end

      3 ->
        if ls.rekey_hs == nil do
          ls
        else
          case Handshake.read_message3(ls.rekey_hs, body) do
            {:ok, hs} ->
              new = Handshake.session(hs)
              # The phase-3 frame we just opened was the last old-key inbound.
              session = Transport.swap_receive(ls.session, new.receive_key)
              session = seal_send(session, ls, rekey_msg(mid, 4, nil))
              session = Transport.swap_send(session, new.send_key)
              write_keylog(ls.epoch + 1, ls.initiator, new.send_key, new.receive_key, new.h, ls.tun.keylog_path)
              report_epoch(ls, ls.epoch + 1)
              GenServer.cast(ls.node, {:link_th, ls.peer, self(), th_prefix(new.h)})
              %{ls | session: session, rekey_hs: nil, epoch: ls.epoch + 1}

            {:error, _} ->
              %{ls | rekey_hs: nil}
          end
        end

      4 ->
        if ls.rekey_session == nil do
          ls
        else
          session = Transport.swap_receive(ls.session, ls.rekey_session.receive_key)
          rk = ls.rekey_session
          write_keylog(ls.epoch + 1, ls.initiator, rk.send_key, rk.receive_key, rk.h, ls.tun.keylog_path)
          report_epoch(ls, ls.epoch + 1)
          GenServer.cast(ls.node, {:link_th, ls.peer, self(), th_prefix(rk.h)})
          %{ls | session: session, rekey_session: nil, epoch: ls.epoch + 1}
        end

      _ ->
        ls
    end
  end

  # Builds a rekey control message, tunneling the raw BMX bytes (phase 4 carries
  # no body).
  defp rekey_msg(mid, phase, nil), do: %{"type" => "rekey", "mid" => mid, "phase" => phase}
  defp rekey_msg(mid, phase, body),
    do: %{"type" => "rekey", "mid" => mid, "phase" => phase, "body" => Base.encode64(body)}

  # Seals a frame and queues it on the link's writer, returning the advanced
  # session.
  defp seal_send(session, ls, inner) do
    {carrier, session} = Transport.seal(session, inner)
    hand_to_writer(ls, Frame.encode(carrier), 0)
    session
  end

  # Queues a sealed frame on the link's writer and counts it at its real size
  # on the wire (D27). `estimate` is what the node already added for it at
  # hand-off (0 for a frame the link made itself), so the count moves by the
  # difference and ends at exactly byte_size(frame) -- which is what the
  # writer takes off once :gen_tcp.send returns.
  defp hand_to_writer(ls, frame, estimate) do
    n = byte_size(frame)
    :atomics.add(ls.queued, 1, n - estimate)
    Kernel.send(ls.writer, {:write, frame, n})
  end

  # How long a deliberate close waits for queued frames to reach a peer that has
  # stopped reading (the same 5000 ms the JS port's closeAfterFlush uses, D23).
  @flush_deadline_ms 5000

  # A link's writer (D26): the only process that sends on the link's socket. Its
  # mailbox is the outbound queue -- unbounded, as the JS and Python ports' socket
  # buffers always were -- so the link process never blocks on a send and always
  # goes back to reading. On a failed send it closes the socket and stops.
  #
  # `queued` counts the bytes handed to this link and not yet written (D27):
  # each frame is counted at its sealed, encoded size (hand_to_writer), and
  # this process takes that same size off once :gen_tcp.send returns. Frames
  # the link makes itself (rekey, bye) are counted too; the mark only ever
  # refuses application sends and relayed data, never control.
  defp writer_loop(socket, queued) do
    receive do
      {:write, bytes, w} ->
        result = :gen_tcp.send(socket, bytes)
        :atomics.sub(queued, 1, w)

        case result do
          :ok ->
            writer_loop(socket, queued)

          {:error, _} ->
            :atomics.put(queued, 1, 0)
            :gen_tcp.close(socket)
        end

      :close_after_flush ->
        # Every {:write} sent before this message has been sent: mailbox order.
        :gen_tcp.close(socket)

      _ ->
        writer_loop(socket, queued)
    end
  end

  # Ends the link after delivering what is already queued -- the bye, most often.
  # The link process stops reading (so no frame is handled for a link the node has
  # let go of) and hands the socket to its writer, which must outlive it: the
  # socket closes when its owner exits. A deadline kills the writer, and with it
  # the socket, if the peer never reads.
  #
  # The socket is made to linger for 0 s first (D45). A port whose owner exits
  # with bytes still in its output queue is not closed: the runtime keeps it,
  # still trying to send, until the queue drains or the peer goes, so a peer
  # that stayed connected and never read held the socket and the bytes for as
  # long as it liked, and the runtime could not halt (halt flushes ports) while
  # one was left. With linger 0 the close discards the queue and resets the
  # connection, which is what giving up on the peer means.
  defp close_after_flush(ls) do
    :inet.setopts(ls.socket, active: false)
    w = ls.writer
    socket = ls.socket

    case :gen_tcp.controlling_process(ls.socket, w) do
      :ok ->
        Kernel.send(w, :close_after_flush)

        spawn(fn ->
          ref = Process.monitor(w)

          receive do
            {:DOWN, ^ref, :process, _, _} -> :ok
          after
            @flush_deadline_ms ->
              :inet.setopts(socket, linger: {true, 0})
              Process.exit(w, :kill)
          end
        end)

      _ ->
        # The writer is already gone (its send failed); nothing can be delivered.
        :gen_tcp.close(ls.socket)
    end
  end

  defp report_epoch(ls, epoch),
    do: GenServer.cast(ls.node, {:rekey_epoch, ls.peer, self(), epoch})

  # Opens a transport frame, converting a malformed line or a transport error
  # into a single :error the caller acts on.
  defp safe_open(session, line) do
    # §0's transport cap, enforced here because nothing else on this path did: the
    # socket's {:packet, :line} option bounds a line at `packet_size` (200000),
    # which is an accident of a socket option rather than the spec's 65536, so this
    # port accepted frames every other port refuses (D21).
    if byte_size(line) > Frame.transport_cap() do
      :error
    else
      decode_and_open(session, line)
    end
  end

  defp decode_and_open(session, line) do
    case JSON.decode(String.trim(line)) do
      {:ok, carrier} ->
        case Transport.open(session, carrier) do
          {:ok, inner, session} -> {:ok, inner, session}
          {:error, _reason} -> :error
        end

      {:error, _reason} ->
        :error
    end
  end

  defp dial(host, port, s) do
    with {:ok, socket} <- dial_socket(host, port) do
      now = System.system_time(:second)
      hs = Handshake.initiator(s.mesh, s.root_public, now, s.cert, s.id_public, s.id_private)
      {m1, hs} = Handshake.write_message1(hs)
      :gen_tcp.send(socket, m1)

      with {:ok, m2} <- :gen_tcp.recv(socket, 0, 5000),
           {:ok, m3, hs} <- Handshake.read_message2_write_message3(hs, m2) do
        :gen_tcp.send(socket, m3)
        session = Handshake.session(hs)
        {:ok, session.peer_cert["label"], socket, session}
      else
        {:error, reason} ->
          :gen_tcp.close(socket)
          {:error, reason}
      end
    end
  end

  defp respond(socket, node, s) do
    now = System.system_time(:second)
    hs = Handshake.responder(s.mesh, s.root_public, now, s.cert, s.id_public, s.id_private)

    with {:ok, m1} <- :gen_tcp.recv(socket, 0, 5000),
         {:ok, m2, hs} <- Handshake.read_message1_write_message2(hs, m1),
         :ok <- :gen_tcp.send(socket, m2),
         {:ok, m3} <- :gen_tcp.recv(socket, 0, 5000),
         {:ok, hs} <- Handshake.read_message3(hs, m3) do
      session = Handshake.session(hs)
      peer = session.peer_cert["label"]
      queued = :atomics.new(1, signed: true)
      link = start_link_process(node, peer, socket, Transport.session(session), false, link_cfg(s), s.tun, session.h, queued)
      GenServer.cast(node, {:link_up, peer, link, queued})
    else
      _ -> :gen_tcp.close(socket)
    end
  end

  defp accept_loop(listen, node, config) do
    case :gen_tcp.accept(listen) do
      {:ok, socket} ->
        # protocol.md §3.1: set on the accepted socket itself, not left to whatever
        # it inherits from the listener. A peer that has already gone makes this
        # fail; that socket is dropped and the loop keeps accepting.
        case :inet.setopts(socket, stream_opts()) do
          :ok ->
            handler = spawn(fn ->
              receive do
                :go -> respond(socket, node, config)
              end
            end)

            :ok = :gen_tcp.controlling_process(socket, handler)
            Kernel.send(handler, :go)

          {:error, _} ->
            :gen_tcp.close(socket)
        end

        accept_loop(listen, node, config)

      {:error, :closed} ->
        :ok
    end
  end

  # Dedup: a bounded set with an eviction queue.
  defp seen?({set, _q}, key), do: MapSet.member?(set, key)

  defp remember({set, q}, key) do
    set = MapSet.put(set, key)
    q = :queue.in(key, q)

    if MapSet.size(set) > @dedup_cap do
      {{:value, old}, q} = :queue.out(q)
      {MapSet.delete(set, old), q}
    else
      {set, q}
    end
  end

  # packet: :line frames on newline; buffer/packet_size must exceed the largest
  # frame (post-quantum bmx2 runs ~20 KB, transport frames up to 64 KiB).
  # A literal IP address is used as one, never handed to the name resolver.
  # OTP passes every string address through its configured lookup first, and on
  # a node whose lookup is `native` (the Unix default) that is the external
  # inet_gethost helper, which under load can time out and answer :nxdomain for
  # "127.0.0.1" -- so a peer configured by IP could fail to dial for a reason
  # that has nothing to do with the peer. Only a real hostname is looked up.
  @doc false
  def dial_address(host) do
    host = if is_binary(host), do: String.to_charlist(host), else: host

    case is_list(host) && :inet.parse_strict_address(host) do
      {:ok, ip} -> ip
      _ -> host
    end
  end

  defp tcp_opts,
    do: [:binary, {:packet, :line}, {:active, false}, {:packet_size, 200_000}, {:buffer, 200_000}]

  # --- Sockets (protocol.md §3.1) ---
  #
  # Every option a peer could observe is set explicitly rather than inherited from
  # the runtime, so an Elixir node's sockets behave like every other port's. Before
  # 3.1 this port listened on IPv4 only, without SO_REUSEADDR (so a node restarted
  # on its port failed with :eaddrinuse while an old connection sat in TIME_WAIT,
  # where every other port rebound), with gen_tcp's backlog of 5, and dialed IPv4
  # addresses only.

  @any6 {0, 0, 0, 0, 0, 0, 0, 0}
  @any4 {0, 0, 0, 0}
  @dial_deadline_ms 5000

  # The errors that mean "this host has no IPv6", for which an unset listen host
  # falls back from :: to 0.0.0.0: exactly §3.1's three. EPROTONOSUPPORT is what
  # socket(AF_INET6) returns inside a FreeBSD jail that has no IPv6
  # (prison_check_af), the same condition by another name; without it a default
  # node could not start at all in such a jail. Any other error fails the start.
  @no_ipv6 [:eafnosupport, :eaddrnotavail, :eprotonosupport]

  # Set on every accepted and every dialed socket. Frames are whole lines written
  # at once, so Nagle only delays them; liveness is the protocol's own probe (§7),
  # so a kernel keepalive would be a second, runtime-dependent detector.
  defp stream_opts, do: [{:nodelay, true}, {:keepalive, false}]

  # SO_REUSEADDR is applied before bind by gen_tcp. The kernel caps the backlog at
  # its own maximum, which is the point: every port asks for 65535 and ends with
  # the queue the host allows. IPV6_V6ONLY is cleared explicitly because FreeBSD
  # defaults it on, and a v6-only socket would refuse IPv4 peers.
  @doc false
  def listen_opts(ip) when tuple_size(ip) == 8,
    do: [:inet6, {:ip, ip}, v6only_off() | common_listen_opts()]

  def listen_opts(ip) when tuple_size(ip) == 4, do: [:inet, {:ip, ip} | common_listen_opts()]

  # OTP on Windows refuses {:ipv6_v6only, false} with :einval (both inet
  # backends, OTP 28.5, found under Wine), so a default node could not start
  # there at all; and Windows defaults the option on, which would refuse IPv4
  # peers. There the same setsockopt is made raw, before bind like the named
  # option: IPPROTO_IPV6 (41), IPV6_V6ONLY (27 in Winsock), a DWORD 0 (D43).
  @doc false
  def v6only_off do
    case :os.type() do
      {:win32, _} -> {:raw, 41, 27, <<0::32-native>>}
      _ -> {:ipv6_v6only, false}
    end
  end

  defp common_listen_opts, do: tcp_opts() ++ [{:reuseaddr, true}, {:backlog, 65_535}]

  defp family_opt(ip) when tuple_size(ip) == 8, do: :inet6
  defp family_opt(ip) when tuple_size(ip) == 4, do: :inet

  @doc false
  # Opens the listening socket. `listen_host` nil (unset) is :: with a fallback to
  # 0.0.0.0 only when the host has no IPv6; any other value is bound as given or
  # fails. `listen` is a test seam: (port, ip) -> {:ok, socket} | {:error, reason}.
  def open_listener(port, listen_host, listen \\ &listen_on/2)

  # The empty string means unset, as in every port (§3.1).
  def open_listener(port, empty, listen) when empty in ["", ~c""], do: open_listener(port, nil, listen)

  def open_listener(port, nil, listen) do
    case listen.(port, @any6) do
      {:error, reason} when reason in @no_ipv6 -> listen.(port, @any4)
      other -> other
    end
  end

  def open_listener(port, host, listen) do
    case listen_address(host) do
      {:ok, ip} -> listen.(port, ip)
      :error -> {:error, {:listen_host_not_a_literal_ip_address, host}}
    end
  end

  defp listen_on(port, ip), do: :gen_tcp.listen(port, listen_opts(ip))

  @doc false
  # A listen host per §3.1 is a literal IPv4 or IPv6 address, refused rather than
  # resolved: which of a name's addresses to bind would be a choice §3.1 does not
  # make. parse_strict_address refuses brackets, spaces, shorthand IPv4 (127.1)
  # and leading zeros, but accepts a zone and drops it silently, so a `%` is
  # refused here, as is an IPv4-mapped address (::ffff:a.b.c.d). An address
  # tuple, Erlang's own literal, is held to the same rule.
  def listen_address({0, 0, 0, 0, 0, 0xFFFF, _, _}), do: :error
  def listen_address(ip) when is_tuple(ip) and tuple_size(ip) in [4, 8], do: {:ok, ip}

  def listen_address(host) when is_binary(host), do: listen_address(String.to_charlist(host))

  def listen_address(host) when is_list(host) do
    with false <- ?% in host,
         {:ok, ip} <- :inet.parse_strict_address(host) do
      listen_address(ip)
    else
      _ -> :error
    end
  end

  def listen_address(_), do: :error

  @doc false
  # Dials `host`: every address it resolves to, in order, one attempt at a time and
  # never two at once, under one 5 s deadline that covers name
  # resolution and every attempt. Each attempt may use all that remains of the
  # deadline; it is not divided between addresses. Returns the first socket that
  # connects, else the last attempt's error (:timeout once the deadline is spent).
  #
  # A literal address is that one address and is never handed to the resolver (D29,
  # see dial_address/1).
  #
  # Order: the §3.1 dial order (dial_order/1), from the set alone. The lookup
  # is resolve_host/2: both families, inside one bound (see there); the order
  # it gives does not matter.
  #
  # `resolve` and `connect` are test seams: resolve is (name, timeout_ms) ->
  # {:ok, [ip]} | {:error, reason}; connect has the shape of :gen_tcp.connect/4.
  def dial_socket(host, port, resolve \\ &resolve_host/2, connect \\ &:gen_tcp.connect/4) do
    deadline = now_ms() + @dial_deadline_ms

    case dial_addresses(dial_address(host), deadline, resolve) do
      {:ok, addrs} -> dial_each(addrs, port, deadline, connect)
      {:error, reason} -> {:error, reason}
    end
  end

  defp dial_addresses(ip, _deadline, _resolve) when is_tuple(ip), do: {:ok, [ip]}

  defp dial_addresses(name, deadline, resolve) do
    case resolve.(name, max(deadline - now_ms(), 0)) do
      {:ok, []} -> {:error, :nxdomain}
      {:ok, addrs} -> {:ok, dial_order(addrs)}
      other -> other
    end
  end

  @doc false
  # The §3.1 dial order, computed from the set alone: duplicates removed, IPv6
  # first, then IPv4, each group ascending by address bytes. The resolver's own
  # order is not used (it follows host policy, and not every runtime can obtain
  # it), so every port dials alike. An address tuple's elements are its bytes
  # (IPv4) or 16-bit words (IPv6), so tuple order is byte order.
  def dial_order(addrs) do
    addrs
    |> Enum.uniq()
    |> Enum.sort_by(fn ip -> {tuple_size(ip) == 4, ip} end)
  end

  @doc false
  # Resolves `name` to its addresses of both families, or {:error, :timeout}
  # once `timeout` ms have passed. The two lookups run one after the other in a
  # task that is abandoned, and killed when it returns, if it overruns, because
  # neither can be interrupted. The answer is a set: dial_order/1 orders it.
  #
  # Not :net.getaddrinfo/1, one AF_UNSPEC call: that takes no hints, and in a
  # Linux container with IPv6 only on loopback it answered "localhost" with
  # 127.0.0.1 alone (as glibc's AI_ADDRCONFIG default does), under Wine too,
  # while :inet.getaddrs/2 gave ::1 as well and every other port (hints given,
  # flags 0) keeps both (D42). :inet.getaddrs/2 asks for one family at a time through
  # the system resolver and applies no such filter.
  #
  # `getaddrs` is a test seam with the shape of :inet.getaddrs/2.
  def resolve_host(name, timeout, getaddrs \\ &:inet.getaddrs/2) do
    task =
      Task.async(fn ->
        try do
          families(name, getaddrs)
        catch
          kind, reason -> {:error, {kind, reason}}
        end
      end)

    case Task.yield(task, timeout) || Task.shutdown(task, :brutal_kill) do
      {:ok, result} -> result
      nil -> {:error, :timeout}
    end
  end

  # A name with addresses in only one family answers the other with an error
  # (:nxdomain, typically); that is not a failure of the lookup. Only when both
  # fail does an error come back: the first that is not :nxdomain, else
  # :nxdomain.
  defp families(name, getaddrs) do
    answers = for family <- [:inet6, :inet], do: getaddrs.(name, family)

    case for({:ok, ips} <- answers, ip <- ips, do: ip) do
      [] ->
        errors = for {:error, reason} <- answers, do: reason
        {:error, Enum.find(errors, :nxdomain, &(&1 != :nxdomain))}

      ips ->
        {:ok, ips}
    end
  end

  defp dial_each(addrs, port, deadline, connect, last_error \\ :timeout)
  defp dial_each([], _port, _deadline, _connect, last_error), do: {:error, last_error}

  defp dial_each([ip | rest], port, deadline, connect, _last_error) do
    case deadline - now_ms() do
      remaining when remaining <= 0 ->
        {:error, :timeout}

      remaining ->
        case connect.(ip, port, [family_opt(ip) | tcp_opts() ++ stream_opts()], remaining) do
          {:ok, socket} -> {:ok, socket}
          {:error, reason} -> dial_each(rest, port, deadline, connect, reason)
        end
    end
  end

  defp now_ms, do: System.monotonic_time(:millisecond)

  # Operational knobs (protocol.md §0): local behavior, never part of the wire
  # contract, read once from the environment at node start. Two nodes with
  # different values still interoperate.
  # First 16 hex chars of the transcript hash — a compact session label both
  # ends agree on (interop --sessions).
  defp th_prefix(h), do: h |> Base.encode16(case: :lower) |> String.slice(0, 16)

  # Emits this session's directional transport keys (security.md §8): a no-op
  # unless BONEMESH_KEYLOG is set. The initiator's send key is I2R and its
  # receive key R2I; the responder is the mirror. Written by the link process,
  # which knows its role and holds the keys. Loud warning once per session.
  defp write_keylog(_epoch, _initiator, _send_key, _recv_key, _h, ""), do: :ok

  defp write_keylog(epoch, initiator, send_key, recv_key, h, path) do
    {i2r, r2i} = if initiator, do: {send_key, recv_key}, else: {recv_key, send_key}
    th = Base.encode16(h, case: :lower)
    line = fn dir, key -> "BMX3_#{dir}_TRAFFIC_#{epoch} #{th} #{Base.encode16(key, case: :lower)}\n" end
    Bonemesh.Keylog.append(path, line.("I2R", i2r) <> line.("R2I", r2i))

    if epoch == 0 do
      IO.puts(:stderr, "WARNING: BONEMESH_KEYLOG is on; transport keys written to #{path} — forward secrecy is defeated for anyone holding that file")
    end

    :ok
  end

  defp load_tunables do
    %{
      probe_timeout_ms: env_int("BONEMESH_PROBE_TIMEOUT_MS", 15_000),
      idle_ms: env_int("BONEMESH_IDLE_MS", 0),
      retry_base_ms: env_int("BONEMESH_RETRY_BASE_MS", 500),
      retry_cap_ms: env_int("BONEMESH_RETRY_CAP_MS", 30_000),
      retry_max_ms: env_int("BONEMESH_RETRY_MAX_MS", 60_000),
      rekey_ms: env_int("BONEMESH_REKEY_MS", 3_600_000),
      rekey_frames: env_int("BONEMESH_REKEY_FRAMES", 65_536),
      rekey_timeout_ms: env_int("BONEMESH_REKEY_TIMEOUT_MS", 10_000),
      keylog_path: System.get_env("BONEMESH_KEYLOG", ""),
      # An app send waits in the retry queue while its link holds this many
      # unwritten bytes (protocol.md §7, D27); 0 = no mark.
      send_hwm: env_int("BONEMESH_SEND_HWM_BYTES", 1_048_576)
    }
  end

  defp env_int(name, fallback), do: Bonemesh.Tunable.env(name, fallback)
end
