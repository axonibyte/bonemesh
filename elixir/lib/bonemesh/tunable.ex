defmodule Bonemesh.Tunable do
  @moduledoc false
  # How a BONEMESH_* integer tunable's value is read (protocol.md §0; the cases
  # are pinned by spec/corpus/tunables.json): an optional minus sign, then one or
  # more ASCII digits 0-9, and nothing else, with a value that fits a signed
  # 64-bit integer. Anything else is refused, so the caller uses the default.
  #
  # Integer.parse/1 was the reader before 3.3.4, and it accepted a leading "+"
  # and any magnitude, so "+12" and a value past the 64-bit range meant something
  # here that they did not mean on the Python, PHP or JS nodes.

  @min -9_223_372_036_854_775_808
  @max 9_223_372_036_854_775_807

  @doc false
  @spec parse(binary()) :: {:ok, integer()} | :error
  def parse(v) when is_binary(v) do
    # \A and \z, not ^ and $: $ also matches before a trailing newline. No `u`
    # flag, so [0-9] is these ten bytes and nothing else.
    if Regex.match?(~r/\A-?[0-9]+\z/, v) do
      n = String.to_integer(v)
      if n >= @min and n <= @max, do: {:ok, n}, else: :error
    else
      :error
    end
  end

  def parse(_), do: :error

  @doc false
  @spec env(String.t(), integer()) :: integer()
  def env(name, fallback) do
    case System.get_env(name) do
      nil ->
        fallback

      v ->
        case parse(v) do
          {:ok, n} -> n
          :error -> fallback
        end
    end
  end
end
