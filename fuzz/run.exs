# Standalone fuzzing & stress-testing runner for Ex2FA.
#
# Usage:
#   mix run fuzz/run.exs
#   mix run fuzz/run.exs --iterations 10000 --seed 42

defmodule Ex2FA.FuzzRunner do
  alias Ex2FA.Crypto
  alias Ex2FA.HOTP
  alias Ex2FA.RecoveryCodes
  alias Ex2FA.TOTP
  alias Ex2FA.URI, as: OTPURI

  @algorithms [:sha, :sha1, :sha256, :sha512]
  @max_u64 0xFFFFFFFFFFFFFFFF
  @safe_alphabet_pool Enum.to_list(?0..?9) ++ Enum.to_list(?A..?Z) ++ ~c"!@#$%^&*+=.?/"

  def main(args) do
    {opts, _, _} =
      OptionParser.parse(args,
        strict: [iterations: :integer, seed: :integer],
        aliases: [n: :iterations, s: :seed]
      )

    iterations = Keyword.get(opts, :iterations, 5_000)
    seed = Keyword.get(opts, :seed, :erlang.phash2(System.system_time(:nanosecond)))
    :rand.seed(:exsss, {seed, seed + 1, seed + 2})

    IO.puts("Starting Ex2FA fuzz runner: iterations=#{iterations}, seed=#{seed}")
    start_ms = System.monotonic_time(:millisecond)

    try do
      run_suite("Crypto", iterations, &fuzz_crypto/0)
      run_suite("HOTP", iterations, &fuzz_hotp/0)
      run_suite("TOTP", iterations, &fuzz_totp/0)
      run_suite("URI", iterations, &fuzz_uri/0)
      run_suite("RecoveryCodes", max(100, div(iterations, 5)), &fuzz_recovery_codes/0)
      run_suite("Stateful", max(50, div(iterations, 25)), &fuzz_stateful/0)
      run_suite("LargePayloads", max(10, div(iterations, 250)), &fuzz_large_payloads/0)
      run_differential_suite(max(200, div(iterations, 5)))

      elapsed = System.monotonic_time(:millisecond) - start_ms
      IO.puts("\nALL FUZZ SUITES PASSED in #{elapsed} ms (seed=#{seed})")
    rescue
      error ->
        IO.puts(
          :stderr,
          "\nFUZZ FAILURE! Reproduce with: mix run fuzz/run.exs --iterations #{iterations} --seed #{seed}"
        )

        reraise error, __STACKTRACE__
    end
  end

  defp run_suite(name, count, fun) do
    t0 = System.monotonic_time(:millisecond)

    for _ <- 1..count do
      fun.()
    end

    elapsed = System.monotonic_time(:millisecond) - t0
    IO.puts("  [PASS] #{String.pad_trailing(name, 16)} #{count} iterations (#{elapsed} ms)")
  end

  defp fuzz_crypto do
    len = :rand.uniform(65) - 1
    raw = if len == 0, do: <<>>, else: :crypto.strong_rand_bytes(len)

    _ = Crypto.decode_secret(raw, :base32)
    _ = Crypto.decode_secret(raw, :raw)

    if len > 0 do
      encoded = Base.encode32(raw, padding: :rand.uniform(2) == 1)
      {:ok, ^raw} = Crypto.decode_secret(String.downcase(encoded), :base32)
    end

    other = if :rand.uniform(2) == 1, do: raw, else: :crypto.strong_rand_bytes(max(1, len))
    expected = raw == other
    ^expected = Crypto.secure_compare(raw, other)
  end

  defp fuzz_hotp do
    {secret, encoding} = random_secret_with_encoding()
    counter = random_u64_counter()
    algorithm = Enum.random(@algorithms)
    digits = :rand.uniform(10)
    window = :rand.uniform(5) - 1
    opts = [algorithm: algorithm, digits: digits, secret_encoding: encoding]

    token = HOTP.generate(secret, counter, opts)
    ^digits = byte_size(token)
    {:ok, ^counter} = HOTP.verify(secret, token, counter, opts)

    max_offset = min(window, @max_u64 - counter)
    offset = if max_offset == 0, do: 0, else: :rand.uniform(max_offset + 1) - 1
    future_token = HOTP.generate(secret, counter + offset, opts)

    {:ok, matched} =
      HOTP.verify(secret, future_token, counter, Keyword.put(opts, :window, window))

    true = matched >= counter and matched <= counter + offset

    {:error, :invalid_token} = HOTP.verify(secret, mutate_token(token), counter, opts)

    garbage = :crypto.strong_rand_bytes(:rand.uniform(16))
    _ = HOTP.verify(garbage, garbage, counter)
  end

  defp fuzz_totp do
    {secret, encoding} = random_secret_with_encoding()
    interval = :rand.uniform(180)
    window = :rand.uniform(4) - 1
    addwindow = :rand.uniform(5) - 3
    time = (window + abs(addwindow) + 2) * interval + :rand.uniform(4_000_000_000)
    algorithm = Enum.random(@algorithms)
    digits = :rand.uniform(10)

    opts = [
      algorithm: algorithm,
      digits: digits,
      period: interval,
      time: time,
      addwindow: addwindow,
      secret_encoding: encoding
    ]

    token = TOTP.generate(secret, opts)
    expected_step = Integer.floor_div(time, interval) + addwindow

    {:ok, ^expected_step} = TOTP.verify(secret, token, opts)

    {:error, :invalid_token} =
      TOTP.verify(secret, token, Keyword.put(opts, :last_step, expected_step))

    case TOTP.verify(secret, token, Keyword.merge(opts, window: window, last_step: expected_step)) do
      {:error, :invalid_token} -> :ok
      {:ok, matched} -> true = matched > expected_step
    end

    {:error, :invalid_token} = TOTP.verify(secret, mutate_token(token), opts)

    garbage = :crypto.strong_rand_bytes(:rand.uniform(16))
    _ = Ex2FA.validate_token(garbage, garbage, window: window)
  end

  defp fuzz_uri do
    secret = Ex2FA.generate_secret(:rand.uniform(24))
    issuer = if :rand.uniform(4) == 1, do: nil, else: random_uri_string(0, 24)
    base_label = random_uri_string(0, 30)

    label =
      if is_binary(issuer) and issuer != "" and :rand.uniform(3) == 1 do
        "#{issuer}:#{base_label}"
      else
        base_label
      end

    uri_str = OTPURI.totp(secret, label, issuer: issuer, algorithm: Enum.random(@algorithms))
    parsed = URI.parse(uri_str)
    "otpauth" = parsed.scheme
    "totp" = parsed.host
    query = URI.decode_query(parsed.query)
    ^secret = query["secret"]

    hotp_uri = Ex2FA.hotp_uri(secret, label, random_u64_counter(), issuer: issuer)
    "otpauth" = URI.parse(hotp_uri).scheme
  end

  defp fuzz_recovery_codes do
    size = :rand.uniform(length(@safe_alphabet_pool) - 1) + 1
    alphabet = @safe_alphabet_pool |> Enum.shuffle() |> Enum.take(size) |> List.to_string()
    count = :rand.uniform(8)

    codes =
      RecoveryCodes.generate(
        count: count,
        groups: :rand.uniform(3),
        group_length: :rand.uniform(3) + 2,
        separator: Enum.random(["-", "_", " ", ""]),
        alphabet: alphabet
      )

    hashed = RecoveryCodes.hash_all(codes)
    chosen = Enum.random(codes)
    {:ok, remaining} = RecoveryCodes.validate(String.downcase(chosen), hashed, hashed: true)
    expected_len = count - 1
    ^expected_len = length(remaining)
    {:error, :invalid_code} = RecoveryCodes.validate(chosen, remaining)
  end

  defp fuzz_stateful do
    secret = Ex2FA.generate_secret(20)
    codes = Ex2FA.generate_recovery_codes(count: 4)

    init = %{
      secret: secret,
      now: 1_700_000_000,
      last_step: nil,
      last_token: nil,
      unused: codes,
      consumed: [],
      hashes: RecoveryCodes.hash_all(codes),
      hotp_counter: 0
    }

    Enum.reduce(1..20, init, fn _, s ->
      case :rand.uniform(5) do
        1 ->
          now = s.now + :rand.uniform(3) * 30
          tok = Ex2FA.generate_token(s.secret, time: now)

          {:ok, step} =
            Ex2FA.verify_token(s.secret, tok, time: now, window: 1, last_step: s.last_step)

          true = is_nil(s.last_step) or step > s.last_step
          %{s | now: now, last_step: step, last_token: tok}

        2 ->
          if s.last_token && s.last_step do
            {:error, :invalid_token} =
              Ex2FA.verify_token(s.secret, s.last_token,
                time: s.now,
                window: 0,
                last_step: s.last_step
              )
          end

          s

        3 ->
          %{s | secret: Ex2FA.generate_secret(20), last_step: nil, last_token: nil}

        4 ->
          case s.unused do
            [c | rest] ->
              {:ok, rem_hashes} = Ex2FA.validate_recovery_code(String.downcase(c), s.hashes)
              {:error, :invalid_code} = Ex2FA.validate_recovery_code(c, rem_hashes)
              %{s | unused: rest, consumed: [c | s.consumed], hashes: rem_hashes}

            [] ->
              s
          end

        5 ->
          target = s.hotp_counter + :rand.uniform(3) - 1
          tok = Ex2FA.generate_hotp(s.secret, target)
          {:ok, matched} = Ex2FA.verify_hotp(s.secret, tok, s.hotp_counter, window: 3)
          %{s | hotp_counter: matched + 1}
      end
    end)
  end

  defp fuzz_large_payloads do
    large_secret = Base.encode32(:crypto.strong_rand_bytes(2_048), padding: false)
    large_unicode = random_uri_string(512, 1_024)
    tok = Ex2FA.generate_token(large_secret, time: 1_700_000_000)
    {:ok, :pass} = Ex2FA.validate_token(large_secret, tok, time: 1_700_000_000)
    {:error, :invalid_token} = Ex2FA.validate_token(large_secret, large_unicode)
    uri = OTPURI.totp(large_secret, large_unicode, issuer: large_unicode)
    "otpauth" = URI.parse(uri).scheme
  end

  defp run_differential_suite(count) do
    t0 = System.monotonic_time(:millisecond)
    python = System.find_executable("python3")

    if is_binary(python) do
      cases =
        for _ <- 1..count do
          {
            Ex2FA.generate_secret(:rand.uniform(40)),
            random_u64_counter(),
            :rand.uniform(4_000_000_000),
            :rand.uniform(300),
            Enum.random([:sha, :sha256, :sha512]),
            :rand.uniform(10)
          }
        end

      payload =
        Enum.map_join(cases, "\n", fn {s, c, ts, iv, alg, d} ->
          py_alg = if alg == :sha, do: "sha1", else: Atom.to_string(alg)
          "#{s}\t#{c}\t#{ts}\t#{iv}\t#{py_alg}\t#{d}"
        end)

      py_script = """
      import sys, base64, hmac, hashlib, struct
      def hotp(key, counter, alg, digits):
          digest = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, alg)).digest()
          offset = digest[-1] & 0x0F
          code = (struct.unpack(">I", digest[offset:offset+4])[0] & 0x7FFFFFFF) % (10 ** digits)
          return str(code).zfill(digits)
      for line in sys.stdin:
          line = line.strip()
          if not line: continue
          s, c, ts, iv, alg, d = line.split("\\t")
          pad = "=" * ((8 - len(s) % 8) % 8)
          key = base64.b32decode(s + pad, casefold=True)
          print(f"{hotp(key, int(c), alg, int(d))}\\t{hotp(key, int(ts)//int(iv), alg, int(d))}")
      """

      tmp =
        Path.join(
          System.tmp_dir!(),
          "ex_2fa_runner_diff_#{:erlang.unique_integer([:positive])}.tsv"
        )

      File.write!(tmp, payload)

      {out, 0} =
        try do
          System.cmd("sh", ["-c", "#{python} -c \"$1\" < \"$2\"", "--", py_script, tmp])
        after
          File.rm(tmp)
        end

      results =
        out
        |> String.split("\n", trim: true)
        |> Enum.map(fn line ->
          [h, t] = String.split(line, "\t")
          {h, t}
        end)

      for {{s, c, ts, iv, alg, d}, {py_h, py_t}} <- Enum.zip(cases, results) do
        opts = [algorithm: alg, digits: d]
        ^py_h = HOTP.generate(s, c, opts)
        ^py_t = TOTP.generate(s, Keyword.merge(opts, time: ts, interval_length: iv))
      end

      elapsed = System.monotonic_time(:millisecond) - t0

      IO.puts(
        "  [PASS] #{String.pad_trailing("Differential", 16)} #{count} vectors vs Python (#{elapsed} ms)"
      )
    else
      IO.puts("  [SKIP] Differential     python3 not found")
    end
  end

  defp random_secret_with_encoding do
    case :rand.uniform(2) do
      1 -> {Ex2FA.generate_secret(:rand.uniform(32)), :base32}
      2 -> {:crypto.strong_rand_bytes(:rand.uniform(48)), :raw}
    end
  end

  defp random_u64_counter do
    case :rand.uniform(5) do
      1 -> 0
      2 -> 0xFFFFFFFF
      3 -> @max_u64 - 1
      4 -> @max_u64
      5 -> :rand.uniform(1_000_000_000) - 1
    end
  end

  defp random_uri_string(min_len, max_len) do
    len = min_len + :rand.uniform(max_len - min_len + 1) - 1

    if len == 0 do
      ""
    else
      1..len
      |> Enum.map(fn _ ->
        case :rand.uniform(4) do
          1 -> <<Enum.random(0x20..0x7E)>>
          2 -> Enum.random([":", "@", "/", "?", "&", "=", "%", "#", "+", " ", "%ZZ"])
          3 -> <<Enum.random(0x00..0x1F)>>
          4 -> random_unicode_scalar()
        end
      end)
      |> IO.iodata_to_binary()
    end
  end

  defp random_unicode_scalar do
    cp =
      case :rand.uniform(3) do
        1 -> :rand.uniform(0xD800) - 1
        2 -> 0xE000 + :rand.uniform(0x10FFFF - 0xE000 + 1) - 1
        3 -> Enum.random([0x200D, 0x202E, 0xFEFF, 0x0301, 0x1F510])
      end

    <<cp::utf8>>
  end

  defp mutate_token(token) do
    len = byte_size(token)
    pos = :rand.uniform(len) - 1
    <<prefix::binary-size(^pos), digit, suffix::binary>> = token
    new_digit = ?0 + rem(digit - ?0 + :rand.uniform(9), 10)
    <<prefix::binary, new_digit, suffix::binary>>
  end
end

Ex2FA.FuzzRunner.main(System.argv())
