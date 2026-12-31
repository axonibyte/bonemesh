defmodule Bonemesh.Keylog do
  @moduledoc false
  # Appends one BONEMESH_KEYLOG record (security.md §8) in one write.
  #
  # The file holds session keys, so a file this creates is its owner's alone:
  # mode 0600. Erlang's file:open takes no creation mode and the VM cannot set
  # its umask, so a new file is created exclusively and narrowed to 0600 before
  # any key is written to it; a file that already exists is appended to as it
  # is. What this cannot close, unlike the ports that pass the mode to open(2):
  # between the create and the chmod the empty file has the umask's mode, so a
  # local user who opens it in that instant keeps a descriptor that can later
  # read keys. On Windows the chmod sets only the read-only attribute.

  @doc false
  def append(path, record) do
    case File.open(path, [:write, :exclusive, :binary]) do
      {:ok, fd} ->
        try do
          :ok = File.chmod(path, 0o600)
          :ok = IO.binwrite(fd, record)
        after
          File.close(fd)
        end

      {:error, :eexist} ->
        File.write!(path, record, [:append])

      {:error, reason} ->
        raise File.Error, reason: reason, action: "create", path: path
    end

    :ok
  end
end
