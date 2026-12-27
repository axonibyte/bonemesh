# Strict tunable reading against the shared corpus (spec/corpus/tunables.json):
# every accepted input reads exactly the pinned value, and every near miss is
# refused, so all seven implementations draw the line in the same place.
[path] = System.argv()
doc = path |> File.read!() |> JSON.decode!()
cases = doc["cases"] || []

if cases == [] do
  IO.puts(:stderr, "corpus declares no tunable cases")
  System.halt(1)
end

failures =
  Enum.reduce(cases, 0, fn c, acc ->
    input = c["input"]
    got = Bonemesh.Tunable.parse(input)

    ok =
      case {c["valid"], got} do
        {true, {:ok, n}} -> Integer.to_string(n) == c["value"]
        {false, :error} -> true
        _ -> false
      end

    if ok do
      acc
    else
      IO.puts("FAIL #{inspect(input)} (#{c["why"]}): want #{if c["valid"], do: c["value"], else: "refused"}, got #{inspect(got)}")
      acc + 1
    end
  end)

IO.puts("tunables: #{length(cases) - failures}/#{length(cases)} cases agree with the corpus")
if failures > 0, do: System.halt(1)
