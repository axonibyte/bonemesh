# Host capabilities the socket tests (socket_test.exs, protocol.md §3.1) depend
# on. A test that needs one the host lacks is excluded here, by tag, and every
# exclusion is printed with its reason so a run never drops a test silently.
#
#   :ipv6           the host can listen on :: (AF_INET6 works at all)
#   :ipv6_loopback  the host can bind ::1 (IPv6 loopback is configured)
#   :no_ipv6        the host has NO IPv6: binding :: fails with a no-IPv6
#                   error. The exact complement of :ipv6 for that reason, so on
#                   every host one side of the fallback runs for real.
#   :time_wait      the host keeps a loopback connection in TIME_WAIT long enough
#                   to observe. FreeBSD 15 shortens TIME_WAIT for local
#                   connections to 2 x net.inet.tcp.msl_local (10 ms by default),
#                   so there the port is free again before a test can probe it.
#                   Windows does not refuse a plain bind (no SO_REUSEADDR) while a
#                   connection sits in TIME_WAIT on the port (seen under Wine 10:
#                   the test's own precondition probe bound), so there too the
#                   hold cannot be observed. Only those two cases are excluded; on
#                   any other host the test runs and asserts the TIME_WAIT itself
#                   before relying on it.
defmodule Bonemesh.TestHost do
  def can_listen?(ip, family) do
    case :gen_tcp.listen(0, [family, {:ip, ip}]) do
      {:ok, s} ->
        :gen_tcp.close(s)
        :ok

      {:error, reason} ->
        {:error, reason}
    end
  end

  def short_local_time_wait? do
    with {:unix, :freebsd} <- :os.type(),
         {out, 0} <- System.cmd("sysctl", ["-n", "net.inet.tcp.msl_local"], stderr_to_stdout: true),
         {ms, _} <- Integer.parse(String.trim(out)) do
      ms > 0 and ms < 1000
    else
      _ -> false
    end
  end
end

any6 = Bonemesh.TestHost.can_listen?({0, 0, 0, 0, 0, 0, 0, 0}, :inet6)
lo6 = Bonemesh.TestHost.can_listen?({0, 0, 0, 0, 0, 0, 0, 1}, :inet6)

exclusions =
  [
    any6 != :ok && {:ipv6, "cannot listen on :: here (#{inspect(any6)})"},
    lo6 != :ok && {:ipv6_loopback, "cannot bind ::1 here (#{inspect(lo6)})"},
    not match?({:error, r} when r in [:eafnosupport, :eaddrnotavail, :eprotonosupport], any6) &&
      {:no_ipv6, "this host has IPv6 (:: -> #{inspect(any6)}), so the no-IPv6 fallback cannot happen for real"},
    Bonemesh.TestHost.short_local_time_wait?() &&
      {:time_wait, "FreeBSD net.inet.tcp.msl_local is under 1 s, so loopback TIME_WAIT is gone before it can be observed"},
    match?({:win32, _}, :os.type()) &&
      {:time_wait, "Windows binds a port without SO_REUSEADDR while a connection holds it in TIME_WAIT, so the hold cannot be observed"}
  ]
  |> Enum.filter(& &1)

for {tag, why} <- exclusions, do: IO.puts("test_helper: excluding @tag #{tag}: #{why}")

ExUnit.start(exclude: Enum.map(exclusions, &elem(&1, 0)))
