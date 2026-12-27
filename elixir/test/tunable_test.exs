defmodule Bonemesh.TunableTest do
  # Strict tunable reading (protocol.md §0). The table mirrors every case in
  # spec/corpus/tunables.json, duplicated here on purpose: this tenant syncs
  # elixir/ alone and cannot see spec/, and interop/check-tunables-elixir.sh is
  # what stops this copy drifting from the corpus. Each row: input, the value
  # read as a decimal string (nil = refused, so the default is used), and why.
  use ExUnit.Case, async: false

  @cases [
    {"0", "0", "zero"},
    {"1200", "1200", "plain"},
    {"-1", "-1", "a minus sign is allowed"},
    {"-0", "0", "negative zero is zero"},
    {"007", "7", "leading zeros are decimal, not octal"},
    {"9223372036854775807", "9223372036854775807", "the signed 64-bit maximum"},
    {"-9223372036854775808", "-9223372036854775808", "the signed 64-bit minimum"},
    {"", nil, "empty: unset"},
    {"+12", nil, "a plus sign is not part of the rule"},
    {"-", nil, "a sign with no digits"},
    {"+", nil, "a sign with no digits"},
    {"--1", nil, "two signs"},
    {" 12", nil, "leading whitespace"},
    {"12 ", nil, "trailing whitespace"},
    {"\t12", nil, "leading tab"},
    {"12\n", nil, "trailing newline (a regex `$` matches before it in several languages)"},
    {"\n12", nil, "leading newline"},
    {"1_000", nil, "digit separator"},
    {"1,000", nil, "thousands separator"},
    {"12abc", nil, "trailing text"},
    {"abc", nil, "no digits"},
    {"1.5", nil, "a decimal point"},
    {"1e3", nil, "an exponent"},
    {"0x10", nil, "a hex prefix"},
    {"\u{663}", nil, "ARABIC-INDIC DIGIT THREE: a digit, but not ASCII"},
    {"\u{FF11}\u{FF12}", nil, "FULLWIDTH DIGITS ONE TWO"},
    {"9223372036854775808", nil, "one past the signed 64-bit maximum"},
    {"-9223372036854775809", nil, "one past the signed 64-bit minimum"},
    {"99999999999999999999999", nil, "far past the 64-bit range"}
  ]

  test "every tunables corpus case reads as pinned" do
    assert length(@cases) == 29, "the mirrored table lost or gained a case"

    for {input, want, why} <- @cases do
      got = Bonemesh.Tunable.parse(input)
      label = "#{inspect(input)} (#{why})"

      case want do
        nil -> assert got == :error, "#{label} was accepted as #{inspect(got)}"
        v -> assert got == {:ok, String.to_integer(v)}, "#{label}: got #{inspect(got)}"
      end
    end
  end

  # The other side: the environment path really goes through parse/1, so a
  # value the corpus refuses falls back to the default rather than being read.
  test "a refused environment value falls back to the default" do
    on_exit(fn -> System.delete_env("BONEMESH_PROBE_TIMEOUT_MS") end)

    for bad <- ["12\n", "+12", "9223372036854775808"] do
      System.put_env("BONEMESH_PROBE_TIMEOUT_MS", bad)
      assert Bonemesh.Tunable.env("BONEMESH_PROBE_TIMEOUT_MS", 15_000) == 15_000,
             "#{inspect(bad)} was not ignored"
    end

    System.put_env("BONEMESH_PROBE_TIMEOUT_MS", "-9223372036854775808")
    assert Bonemesh.Tunable.env("BONEMESH_PROBE_TIMEOUT_MS", 15_000) == -9_223_372_036_854_775_808
  end
end
