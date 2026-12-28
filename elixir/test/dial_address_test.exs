defmodule Bonemesh.DialAddressTest do
  # D29: a peer configured by literal IP must be dialled as that IP, never sent
  # through the name resolver.
  #
  # OTP hands every string address to its configured lookup before connecting.
  # Where that lookup is `native` (the Unix default) it is the external
  # inet_gethost helper, which under load can time out and answer :nxdomain --
  # seen here once for "127.0.0.1", in a 42 s run against ~4 s normally. So a
  # node could fail to reach a peer for a reason that has nothing to do with it.
  #
  # Oracle: call counting on :inet.gethostbyname_tm/4, the one function every
  # string lookup goes through. A dial by literal IP must make no call to it; the
  # control proves the counter does see a real lookup, so a zero means "not
  # looked up" rather than "not measured".
  #
  # What this does NOT prove: anything about hostnames, which are still looked
  # up and still subject to the resolver's behaviour under load.
  use ExUnit.Case, async: false

  alias Bonemesh.{Cert, Crypto, Node}

  @mesh "acme-prod"
  @lookup {:inet, :gethostbyname_tm, 4}

  setup do
    {root_pub, root_priv} = Crypto.mldsa_generate(:mldsa87)
    %{root_pub: root_pub, root_priv: root_priv}
  end

  defp start_node(ctx, label) do
    {pub, priv} = Crypto.mldsa_generate(:mldsa65)
    now = System.system_time(:second)
    cert = Cert.new(@mesh, label, pub, now - 100, now + 3600) |> Cert.sign(ctx.root_priv)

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
        :exit, _ -> :ok
      end
    end)

    node
  end

  defp count_lookups(fun) do
    :erlang.trace_pattern(@lookup, true, [:call_count])
    :erlang.trace_pattern(@lookup, :restart, [:call_count])

    try do
      result = fun.()
      {:call_count, n} = :erlang.trace_info(@lookup, :call_count)
      {result, n}
    after
      :erlang.trace_pattern(@lookup, false, [:call_count])
    end
  end

  test "a literal address is read as an address, and a hostname is left for the resolver" do
    assert Node.dial_address("127.0.0.1") == {127, 0, 0, 1}
    assert Node.dial_address(~c"127.0.0.1") == {127, 0, 0, 1}
    assert Node.dial_address("::1") == {0, 0, 0, 0, 0, 0, 0, 1}
    assert Node.dial_address({10, 0, 0, 2}) == {10, 0, 0, 2}
    assert Node.dial_address("peer.example") == ~c"peer.example"
    # Strict: the shorthand forms :inet.parse_address accepts are not addresses.
    assert Node.dial_address("127.1") == ~c"127.1"
  end

  test "the lookup counter sees a real lookup (control)" do
    {_, n} = count_lookups(fn -> :inet.getaddr(~c"localhost", :inet) end)
    assert n > 0, "call counting did not see a hostname lookup, so a zero below would prove nothing"
  end

  test "a node dials a peer given by literal IP without asking the resolver", ctx do
    alpha = start_node(ctx, "alpha")
    beta = start_node(ctx, "beta")

    {result, n} = count_lookups(fn -> Node.connect(alpha, "127.0.0.1", Node.port(beta)) end)

    assert {:ok, _} = result
    assert n == 0, "dialling 127.0.0.1 went through the name resolver #{n} time(s)"
  end
end
