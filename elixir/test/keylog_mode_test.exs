defmodule Bonemesh.KeylogModeTest do
  # The key log holds session keys, so a node that creates it makes it its
  # owner's alone: mode 0600 (security.md §8).
  #
  # The umask must be permissive for this to mean anything, or a creation mode
  # of 0666 would pass on a machine whose umask is 077. The VM cannot set its
  # own umask, so the write runs in a child `elixir` started under `umask 000`,
  # with this build's ebin on its code path. The child also creates a control
  # file with no requested mode, which must come out 0666: that proves the
  # umask really was 000, so the test cannot pass because the staging failed.
  # Not on Windows, which has no POSIX file mode.
  use ExUnit.Case, async: true
  import Bitwise

  @moduletag skip: (if match?({:win32, _}, :os.type()), do: "no POSIX file mode on Windows", else: false)

  test "the key log is created owner-only" do
    dir = Path.join(System.tmp_dir!(), "bonemesh-keylog-mode-#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    on_exit(fn -> File.rm_rf(dir) end)
    keylog = Path.join(dir, "keys.log")
    control = Path.join(dir, "control")
    ebin = Path.dirname(:code.which(Bonemesh.Keylog))
    elixir = System.find_executable("elixir")

    script = ~S"""
    [keylog, control] = System.argv()
    Bonemesh.Keylog.append(keylog, "BMX3_I2R_TRAFFIC_0 00 00\n")
    File.write!(control, "")
    """

    shell = ~S(umask 000 && exec "$0" -pa "$1" -e "$2" -- "$3" "$4")

    {out, status} =
      System.cmd("sh", ["-c", shell, elixir, ebin, script, keylog, control], stderr_to_stdout: true)

    assert status == 0, "the child failed: #{out}"
    assert (File.stat!(control).mode &&& 0o777) == 0o666, "the child's umask was not 000, so the mode below proves nothing"
    mode = File.stat!(keylog).mode &&& 0o777
    assert mode == 0o600, "the key log was created with mode #{Integer.to_string(mode, 8)}, want 600"
    assert File.stat!(keylog).size > 0, "the key log was created but nothing was written to it"
  end
end
