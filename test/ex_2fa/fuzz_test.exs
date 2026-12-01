defmodule Ex2FA.FuzzTest do
  @moduledoc """
  Zero-dependency generative & mutational fuzz tests for Ex2FA.

  Configure iterations and seed via environment variables:

      FUZZ_ITERATIONS=1000 FUZZ_SEED=12345 mix test test/ex_2fa/fuzz_test.exs
  """

  use ExUnit.Case, async: true

  alias Ex2FA.Crypto
  alias Ex2FA.HOTP
  alias Ex2FA.RecoveryCodes
  alias Ex2FA.TOTP
  alias Ex2FA.URI, as: OTPURI

  @moduletag :fuzz

  @algorithms [:sha, :sha1, :sha256, :sha512]
  @max_u64 0xFFFFFFFFFFFFFFFF
  @non_binaries [nil, 0, -1, 123_456, 3.14, :atom, [], %{}, {:tuple}]
  @safe_alphabet_pool Enum.to_list(?0..?9) ++ Enum.to_list(?A..?Z) ++ ~c"!@#$%^&*+=.?/"

  setup do
    iterations =
      case System.get_env("FUZZ_ITERATIONS") do
        nil -> 200
        val -> String.to_integer(val)
      end

    seed =
      case System.get_env("FUZZ_SEED") do
        nil -> :erlang.phash2({System.system_time(:nanosecond), self()})
        val -> String.to_integer(val)
      end

    :rand.seed(:exsss, {seed, seed + 1, seed + 2})
    {:ok, iterations: iterations, seed: seed}
  end

  describe "Crypto fuzzing" do
    test "decode_secret/2 never crashes on arbitrary bytes or non-binaries", %{
      iterations: iterations
    } do
      for _ <- 1..iterations do
        raw = random_bytes(0, 128)
        assert match?({:ok, _}, Crypto.decode_secret(raw, :raw)) or raw == <<>>

        case Crypto.decode_secret(raw, :base32) do
          {:ok, decoded} -> assert byte_size(decoded) > 0
          {:error, :invalid_secret} -> :ok
        end
      end

      for term <- @non_binaries do
        assert {:error, :invalid_secret} == Crypto.decode_secret(term, :base32)
        assert {:error, :invalid_secret} == Crypto.decode_secret(term, :raw)
      end
    end

    test "Base32 decoding tolerates random case, whitespace, and trailing padding", %{
      iterations: iterations
    } do
      for _ <- 1..iterations do
        raw = random_bytes(1, 64)
        encoded = Base.encode32(raw, padding: :rand.uniform(2) == 1)
        mutated = mutate_base32_formatting(encoded)

        assert {:ok, ^raw} = Crypto.decode_secret(mutated, :base32)
      end
    end

    test "secure_compare/2 matches == on arbitrary and single-bit-flipped binaries", %{
      iterations: iterations
    } do
      for _ <- 1..iterations do
        a = random_bytes(0, 64)

        b =
          case :rand.uniform(3) do
            1 -> a
            2 -> flip_random_bit(a)
            3 -> random_bytes(0, 64)
          end

        assert Crypto.secure_compare(a, b) == (a == b)
      end

      for term <- @non_binaries do
        refute Crypto.secure_compare(term, "abc")
        refute Crypto.secure_compare("abc", term)
      end
    end
  end

  describe "HOTP fuzzing" do
    test "round-trip across 1..10 digits, raw/base32 secrets, 64-bit boundaries, and mutations",
         %{
           iterations: iterations
         } do
      for _ <- 1..iterations do
        {secret, encoding} = random_secret_with_encoding()
        counter = random_u64_counter()
        algorithm = Enum.random(@algorithms)
        digits = :rand.uniform(10)
        window = :rand.uniform(6) - 1

        opts = [algorithm: algorithm, digits: digits, secret_encoding: encoding]
        token = HOTP.generate(secret, counter, opts)

        assert byte_size(token) == digits
        assert token =~ ~r/^\d+$/

        # Exact counter verification
        assert {:ok, ^counter} = HOTP.verify(secret, token, counter, opts)
        assert {:ok, :pass} = HOTP.validate(secret, token, counter, opts)

        # Look-ahead window verification (respecting 64-bit cap)
        max_offset = min(window, @max_u64 - counter)
        offset = if max_offset == 0, do: 0, else: :rand.uniform(max_offset + 1) - 1
        future_token = HOTP.generate(secret, counter + offset, opts)

        assert {:ok, matched} =
                 HOTP.verify(secret, future_token, counter, Keyword.put(opts, :window, window))

        assert matched >= counter and matched <= counter + offset

        # Multi-strategy mutated token must fail at window 0
        mutated = mutate_token(token)
        assert {:error, :invalid_token} == HOTP.verify(secret, mutated, counter, opts)
      end
    end

    test "verify/4 and validate/4 never crash on adversarial inputs", %{iterations: iterations} do
      for _ <- 1..iterations do
        secret = random_adversarial_term()
        token = random_adversarial_term()

        counter =
          Enum.random([
            -10,
            -1,
            0,
            1,
            @max_u64,
            @max_u64 + 1,
            nil,
            "0",
            :rand.uniform(999_999)
          ])

        assert match?({:ok, _}, HOTP.verify(secret, token, counter)) or
                 match?({:error, :invalid_token}, HOTP.verify(secret, token, counter))

        result = HOTP.validate(secret, token, counter)

        assert result in [{:ok, :pass}, {:error, :invalid_token}] or
                 match?({:error, msg} when is_binary(msg), result)
      end
    end
  end

  describe "TOTP fuzzing" do
    test "round-trip across time formats, addwindow, window symmetry, and replay protection", %{
      iterations: iterations
    } do
      for _ <- 1..iterations do
        {secret, encoding} = random_secret_with_encoding()
        interval = :rand.uniform(300)
        window = :rand.uniform(5) - 1
        addwindow = :rand.uniform(5) - 3
        min_time = (window + abs(addwindow) + 2) * interval
        time = min_time + :rand.uniform(4_000_000_000)
        algorithm = Enum.random(@algorithms)
        digits = :rand.uniform(10)

        opts = [
          algorithm: algorithm,
          token_length: digits,
          interval_length: interval,
          time: time,
          addwindow: addwindow,
          secret_encoding: encoding
        ]

        token = TOTP.generate(secret, opts)
        expected_step = Integer.floor_div(time, interval) + addwindow

        assert byte_size(token) == digits
        assert token =~ ~r/^\d+$/

        # Exact verify & validate via Ex2FA facade with varied time formats
        time_input =
          case :rand.uniform(3) do
            1 -> time
            2 -> DateTime.from_unix!(time)
            3 -> {div(time, 1_000_000), rem(time, 1_000_000), :rand.uniform(999_999)}
          end

        facade_opts = Keyword.put(opts, :time, time_input)
        assert {:ok, ^expected_step} = Ex2FA.verify_token(secret, token, facade_opts)
        assert {:ok, :pass} = Ex2FA.validate_token(secret, token, facade_opts)
        assert Integer.floor_div(time, interval) == TOTP.time_step(time_input, interval)

        # Window symmetry: any step in [-window..+window] is accepted
        offset = if window == 0, do: 0, else: :rand.uniform(2 * window + 1) - 1 - window
        offset_token = TOTP.generate(secret, Keyword.put(opts, :time, time + offset * interval))

        assert {:ok, matched_step} =
                 TOTP.verify(secret, offset_token, Keyword.put(opts, :window, window))

        assert matched_step >= expected_step - window and matched_step <= expected_step + window

        # Replay protection: with window 0, same step is ALWAYS rejected
        assert {:error, :invalid_token} ==
                 TOTP.verify(secret, token, Keyword.put(opts, :last_step, expected_step))

        # With window > 0, no step <= expected_step may ever be accepted
        replay_opts = Keyword.merge(opts, window: window, last_step: expected_step)

        case TOTP.verify(secret, token, replay_opts) do
          {:error, :invalid_token} -> :ok
          {:ok, matched} -> assert matched > expected_step
        end

        earlier_token = TOTP.generate(secret, Keyword.put(opts, :time, time - interval))

        case TOTP.verify(secret, earlier_token, replay_opts) do
          {:error, :invalid_token} -> :ok
          {:ok, matched} -> assert matched > expected_step
        end

        # Replay protection via :since (when addwindow == 0, since: time blocks expected_step)
        if addwindow == 0 do
          assert {:error, :invalid_token} ==
                   TOTP.validate(secret, token, Keyword.put(opts, :since, time))
        end

        # Mutated token rejected at window 0
        mutated = mutate_token(token)
        assert {:error, :invalid_token} == TOTP.verify(secret, mutated, opts)
      end
    end

    test "validate_token/3 never crashes on arbitrary garbage and extreme timestamps", %{
      iterations: iterations
    } do
      for _ <- 1..iterations do
        secret = random_adversarial_term()
        token = random_adversarial_term()
        window = Enum.random([-5, -1, 0, 1, 2])
        time = Enum.random([-1000, -1, 0, 1, 1_700_000_000, @max_u64 * 30])

        result = Ex2FA.validate_token(secret, token, window: window, time: time)

        assert result in [
                 {:ok, :pass},
                 {:error, :invalid_token},
                 {:error, "Both secret and token must be strings"}
               ]
      end
    end
  end

  describe "URI fuzzing" do
    test "otpauth URIs always parse cleanly with truly random ASCII, reserved, control & Unicode strings",
         %{iterations: iterations} do
      for _ <- 1..iterations do
        secret = Ex2FA.generate_secret(:rand.uniform(32))
        issuer = if :rand.uniform(4) == 1, do: nil, else: random_uri_string(0, 32)
        base_label = random_uri_string(0, 40)

        label =
          if is_binary(issuer) and issuer != "" and :rand.uniform(3) == 1 do
            "#{issuer}:#{base_label}"
          else
            base_label
          end

        algorithm = Enum.random(@algorithms)
        digits = :rand.uniform(5) + 5
        period = :rand.uniform(120)

        uri_str =
          OTPURI.totp(secret, label,
            issuer: issuer,
            algorithm: algorithm,
            digits: digits,
            period: period
          )

        parsed = URI.parse(uri_str)
        assert parsed.scheme == "otpauth"
        assert parsed.host == "totp"

        query = URI.decode_query(parsed.query)
        assert query["secret"] == secret

        if is_binary(issuer) and issuer != "" do
          assert query["issuer"] == issuer
        end

        hotp_counter = random_u64_counter()
        hotp_uri_str = Ex2FA.hotp_uri(secret, label, hotp_counter, issuer: issuer, digits: digits)
        hotp_parsed = URI.parse(hotp_uri_str)
        assert hotp_parsed.scheme == "otpauth"
        assert hotp_parsed.host == "hotp"
        hotp_query = URI.decode_query(hotp_parsed.query)
        assert hotp_query["counter"] == Integer.to_string(hotp_counter)
        assert hotp_query["secret"] == secret

        legacy_url = Ex2FA.generate_url(secret, label, issuer)

        assert String.starts_with?(
                 legacy_url,
                 "https://chart.googleapis.com/chart?cht=qr&chs=200x200&chl="
               )
      end
    end
  end

  describe "RecoveryCodes fuzzing" do
    test "generation uniqueness, random custom alphabets, formatting, hashing, and single-use consumption",
         %{iterations: iterations} do
      batch_runs = max(10, div(iterations, 4))

      for _ <- 1..batch_runs do
        alphabet = random_valid_alphabet()
        count = :rand.uniform(12)
        groups = :rand.uniform(4)
        group_length = :rand.uniform(4) + 2
        separator = Enum.random(["-", "_", " ", ""])

        codes =
          RecoveryCodes.generate(
            count: count,
            groups: groups,
            group_length: group_length,
            separator: separator,
            alphabet: alphabet
          )

        assert length(codes) == count
        assert length(Enum.uniq(codes)) == count
        assert length(Enum.uniq(Enum.map(codes, &RecoveryCodes.normalize/1))) == count

        chosen = Enum.random(codes)
        mangled = mangle_recovery_code(chosen)

        # Plaintext validation
        assert {:ok, remaining} = RecoveryCodes.validate(mangled, codes, hashed: false)
        assert length(remaining) == count - 1
        assert {:error, :invalid_code} == RecoveryCodes.validate(chosen, remaining)

        # Hashed validation
        hashed = RecoveryCodes.hash_all(codes)
        assert {:ok, remaining_hashes} = RecoveryCodes.validate(mangled, hashed, hashed: true)
        assert length(remaining_hashes) == count - 1
        assert {:error, :invalid_code} == RecoveryCodes.validate(chosen, remaining_hashes)
      end
    end

    test "validate/3 never crashes on adversarial inputs", %{iterations: iterations} do
      codes = RecoveryCodes.generate(count: 3)
      hashed = RecoveryCodes.hash_all(codes)

      for _ <- 1..iterations do
        input = random_adversarial_term()

        assert match?({:error, :invalid_code}, RecoveryCodes.validate(input, codes)) or
                 match?({:ok, _}, RecoveryCodes.validate(input, codes))

        assert match?({:error, :invalid_code}, RecoveryCodes.validate(input, hashed)) or
                 match?({:ok, _}, RecoveryCodes.validate(input, hashed))
      end
    end
  end

  describe "Differential fuzzing (Elixir vs independent Python hmac/hashlib oracle)" do
    test "HOTP and TOTP outputs match Python reference implementation across random inputs", %{
      iterations: iterations
    } do
      python = System.find_executable("python3")
      assert is_binary(python), "python3 is required for cross-language differential fuzzing"

      cases =
        for _ <- 1..iterations do
          secret = Ex2FA.generate_secret(:rand.uniform(48))
          counter = random_u64_counter()
          time = :rand.uniform(4_000_000_000)
          interval = :rand.uniform(300)
          algorithm = Enum.random([:sha, :sha256, :sha512])
          digits = :rand.uniform(10)

          %{
            secret: secret,
            counter: counter,
            time: time,
            interval: interval,
            algorithm: algorithm,
            digits: digits
          }
        end

      # Batch all cases into one Python invocation for speed (~30ms for 200+ vectors)
      stdin_payload =
        Enum.map_join(cases, "\n", fn c ->
          py_alg =
            case c.algorithm do
              :sha -> "sha1"
              :sha256 -> "sha256"
              :sha512 -> "sha512"
            end

          "#{c.secret}\t#{c.counter}\t#{c.time}\t#{c.interval}\t#{py_alg}\t#{c.digits}"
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
          if not line:
              continue
          secret, counter, ts, interval, alg, digits = line.split("\\t")
          pad = "=" * ((8 - len(secret) % 8) % 8)
          key = base64.b32decode(secret + pad, casefold=True)
          h = hotp(key, int(counter), alg, int(digits))
          t = hotp(key, int(ts) // int(interval), alg, int(digits))
          print(f"{h}\\t{t}")
      """

      tmp_input =
        Path.join(System.tmp_dir!(), "ex_2fa_diff_#{:erlang.unique_integer([:positive])}.tsv")

      File.write!(tmp_input, stdin_payload)

      {output, 0} =
        try do
          System.cmd("sh", ["-c", "#{python} -c \"$1\" < \"$2\"", "--", py_script, tmp_input])
        after
          File.rm(tmp_input)
        end

      py_results =
        output
        |> String.split("\n", trim: true)
        |> Enum.map(fn line ->
          [h, t] = String.split(line, "\t")
          {h, t}
        end)

      assert length(py_results) == length(cases)

      for {c, {py_hotp, py_totp}} <- Enum.zip(cases, py_results) do
        opts = [algorithm: c.algorithm, digits: c.digits]
        ex_hotp = HOTP.generate(c.secret, c.counter, opts)

        ex_totp =
          TOTP.generate(
            c.secret,
            Keyword.merge(opts, time: c.time, interval_length: c.interval)
          )

        assert ex_hotp == py_hotp, "HOTP mismatch for #{inspect(c)}"
        assert ex_totp == py_totp, "TOTP mismatch for #{inspect(c)}"
      end
    end
  end

  describe "Stateful model-based fuzzing" do
    test "random multi-step account lifecycle sequences preserve security invariants", %{
      iterations: iterations
    } do
      sessions = max(10, div(iterations, 10))

      for _ <- 1..sessions do
        initial_secret = Ex2FA.generate_secret(20)
        initial_codes = Ex2FA.generate_recovery_codes(count: 6)

        initial_state = %{
          secret: initial_secret,
          old_secrets: [],
          interval: 30,
          window: 1,
          now: 1_700_000_000,
          last_step: nil,
          last_token: nil,
          unused_codes: initial_codes,
          consumed_codes: [],
          stored_hashes: Ex2FA.RecoveryCodes.hash_all(initial_codes),
          hotp_counter: 0,
          used_hotp_tokens: []
        }

        Enum.reduce(1..30, initial_state, fn _, state ->
          run_stateful_step(state)
        end)
      end
    end
  end

  describe "Large payload & full Unicode fuzzing" do
    test "handles multi-kilobyte adversarial payloads without crashing or stalling" do
      large_secret_bytes = :crypto.strong_rand_bytes(4_096)
      large_secret_b32 = Base.encode32(large_secret_bytes, padding: false)
      large_garbage = :crypto.strong_rand_bytes(16_384)
      large_unicode = random_full_unicode_string(2_048)

      # Large secret works for TOTP/HOTP
      token = Ex2FA.generate_token(large_secret_b32, time: 1_700_000_000)
      assert {:ok, :pass} == Ex2FA.validate_token(large_secret_b32, token, time: 1_700_000_000)

      # Large garbage inputs rejected cleanly without crash
      assert {:error, :invalid_token} == Ex2FA.validate_token(large_garbage, large_garbage)
      assert {:error, :invalid_token} == Ex2FA.validate_token(large_secret_b32, large_unicode)
      assert {:error, :invalid_token} == HOTP.verify(large_garbage, large_unicode, 0)

      # Large Unicode label & issuer URI round-trips cleanly
      uri = OTPURI.totp(large_secret_b32, large_unicode, issuer: large_unicode)
      parsed = URI.parse(uri)
      assert parsed.scheme == "otpauth"
      query = URI.decode_query(parsed.query)
      assert query["secret"] == large_secret_b32
      assert query["issuer"] == large_unicode

      # Large recovery code input & large stored list (no ReDoS / crash)
      codes = RecoveryCodes.generate(count: 200)
      hashed = RecoveryCodes.hash_all(codes)
      assert {:error, :invalid_code} == RecoveryCodes.validate(large_unicode, hashed)

      assert {:error, :invalid_code} ==
               RecoveryCodes.validate(String.duplicate(" -_", 4_000), hashed)
    end
  end

  # -- Generative & Mutational Helpers --

  defp random_bytes(min_len, max_len) do
    len = min_len + :rand.uniform(max_len - min_len + 1) - 1
    if len == 0, do: <<>>, else: :crypto.strong_rand_bytes(len)
  end

  defp random_secret_with_encoding do
    case :rand.uniform(2) do
      1 -> {Ex2FA.generate_secret(:rand.uniform(48)), :base32}
      2 -> {random_bytes(1, 64), :raw}
    end
  end

  defp random_u64_counter do
    case :rand.uniform(6) do
      1 -> 0
      2 -> 1
      3 -> 0xFFFFFFFF
      4 -> @max_u64 - 1
      5 -> @max_u64
      6 -> :rand.uniform(1_000_000_000_000) - 1
    end
  end

  defp random_uri_string(min_len, max_len) do
    len = min_len + :rand.uniform(max_len - min_len + 1) - 1

    if len == 0 do
      ""
    else
      1..len
      |> Enum.map(fn _ ->
        case :rand.uniform(5) do
          1 -> <<Enum.random(0x20..0x7E)>>
          2 -> Enum.random([":", "@", "/", "?", "&", "=", "%", "#", "+", " ", "%ZZ", "\r", "\n"])
          3 -> <<Enum.random(0x00..0x1F)>>
          4 -> random_unicode_scalar()
          5 -> <<Enum.random(?a..?z)>>
        end
      end)
      |> IO.iodata_to_binary()
    end
  end

  defp random_full_unicode_string(len) do
    1..len
    |> Enum.map(fn _ -> random_unicode_scalar() end)
    |> IO.iodata_to_binary()
  end

  # Samples across the entire valid Unicode scalar space: 0x0000..0xD7FF and 0xE000..0x10FFFF
  defp random_unicode_scalar do
    cp =
      case :rand.uniform(4) do
        1 -> :rand.uniform(0x0080) - 1
        2 -> :rand.uniform(0xD800) - 1
        3 -> 0xE000 + :rand.uniform(0x10FFFF - 0xE000 + 1) - 1
        4 -> Enum.random([0x200D, 0x200E, 0x202E, 0xFEFF, 0x0301, 0x1F510])
      end

    <<cp::utf8>>
  end

  defp run_stateful_step(state) do
    action =
      Enum.random([
        :totp_login_advance,
        :totp_replay_last,
        :totp_drift_future,
        :totp_old_secret,
        :rotate_secret,
        :use_recovery_code,
        :replay_recovery_code,
        :hotp_resync
      ])

    case action do
      :totp_login_advance ->
        # Advance time by 1..3 intervals so step strictly increases
        new_now = state.now + :rand.uniform(3) * state.interval
        token = Ex2FA.generate_token(state.secret, time: new_now, interval_length: state.interval)

        assert {:ok, step} =
                 Ex2FA.verify_token(state.secret, token,
                   time: new_now,
                   interval_length: state.interval,
                   window: state.window,
                   last_step: state.last_step
                 )

        assert is_nil(state.last_step) or step > state.last_step
        %{state | now: new_now, last_step: step, last_token: token}

      :totp_replay_last ->
        if state.last_token && state.last_step do
          # Replaying the exact last token at the same time must ALWAYS be rejected
          assert {:error, :invalid_token} ==
                   Ex2FA.verify_token(state.secret, state.last_token,
                     time: state.now,
                     interval_length: state.interval,
                     window: 0,
                     last_step: state.last_step
                   )
        end

        state

      :totp_drift_future ->
        # Client clock is 1 step ahead (within window=1), server verifies and advances last_step
        base_now = state.now + state.interval
        client_token = Ex2FA.generate_token(state.secret, time: base_now + state.interval)

        assert {:ok, step} =
                 Ex2FA.verify_token(state.secret, client_token,
                   time: base_now,
                   window: state.window,
                   last_step: state.last_step
                 )

        assert is_nil(state.last_step) or step > state.last_step
        %{state | now: base_now + state.interval, last_step: step, last_token: client_token}

      :totp_old_secret ->
        case state.old_secrets do
          [old | _] ->
            old_token = Ex2FA.generate_token(old, time: state.now)
            current_token = Ex2FA.generate_token(state.secret, time: state.now)

            if old_token != current_token do
              assert {:error, :invalid_token} ==
                       Ex2FA.verify_token(state.secret, old_token, time: state.now, window: 0)
            end

          [] ->
            :ok
        end

        state

      :rotate_secret ->
        new_secret = Ex2FA.generate_secret(20)

        %{
          state
          | secret: new_secret,
            old_secrets: [state.secret | Enum.take(state.old_secrets, 3)],
            last_step: nil,
            last_token: nil
        }

      :use_recovery_code ->
        case state.unused_codes do
          [code | rest] ->
            mangled = mangle_recovery_code(code)

            assert {:ok, remaining_hashes} =
                     Ex2FA.validate_recovery_code(mangled, state.stored_hashes)

            assert length(remaining_hashes) == length(state.stored_hashes) - 1

            %{
              state
              | unused_codes: rest,
                consumed_codes: [code | state.consumed_codes],
                stored_hashes: remaining_hashes
            }

          [] ->
            state
        end

      :replay_recovery_code ->
        case state.consumed_codes do
          [used | _] ->
            assert {:error, :invalid_code} ==
                     Ex2FA.validate_recovery_code(used, state.stored_hashes)

          [] ->
            :ok
        end

        state

      :hotp_resync ->
        skip = :rand.uniform(4) - 1
        target_counter = state.hotp_counter + skip
        token = Ex2FA.generate_hotp(state.secret, target_counter)

        assert {:ok, matched} =
                 Ex2FA.verify_hotp(state.secret, token, state.hotp_counter, window: 3)

        assert matched >= state.hotp_counter and matched <= target_counter
        next_counter = matched + 1

        # Old token cannot be replayed at exact next_counter (unless 1-in-10^6 collision)
        next_token = Ex2FA.generate_hotp(state.secret, next_counter)

        if token != next_token do
          assert {:error, :invalid_token} == Ex2FA.verify_hotp(state.secret, token, next_counter)
        end

        %{state | hotp_counter: next_counter, used_hotp_tokens: [token | state.used_hotp_tokens]}
    end
  end

  defp random_valid_alphabet do
    size = :rand.uniform(length(@safe_alphabet_pool) - 1) + 1

    @safe_alphabet_pool
    |> Enum.shuffle()
    |> Enum.take(size)
    |> List.to_string()
  end

  defp random_adversarial_term do
    case :rand.uniform(6) do
      1 -> Enum.random(@non_binaries)
      2 -> ""
      3 -> random_bytes(1, 64)
      4 -> String.duplicate("=", :rand.uniform(16))
      5 -> random_uri_string(1, 32)
      6 -> Enum.random(["   ", "\0\0\0", "000000", "999999", "JBSWY3DPEHPK3PXP"])
    end
  end

  defp flip_random_bit(<<>>), do: <<0>>

  defp flip_random_bit(bin) do
    byte_idx = :rand.uniform(byte_size(bin)) - 1
    bit_mask = Bitwise.bsl(1, :rand.uniform(8) - 1)
    <<prefix::binary-size(^byte_idx), target, suffix::binary>> = bin
    <<prefix::binary, Bitwise.bxor(target, bit_mask), suffix::binary>>
  end

  defp mutate_token(token) do
    len = byte_size(token)

    case :rand.uniform(4) do
      1 ->
        # Flip a digit at a random position
        pos = :rand.uniform(len) - 1
        <<prefix::binary-size(^pos), digit, suffix::binary>> = token
        new_digit = ?0 + rem(digit - ?0 + :rand.uniform(9), 10)
        <<prefix::binary, new_digit, suffix::binary>>

      2 ->
        # Append an extra digit
        token <> "0"

      3 ->
        # Truncate by 1 char
        binary_part(token, 0, len - 1)

      4 ->
        # Replace a random position with a non-digit ASCII char
        pos = :rand.uniform(len) - 1
        <<prefix::binary-size(^pos), _digit, suffix::binary>> = token
        <<prefix::binary, ?X, suffix::binary>>
    end
  end

  defp mutate_base32_formatting(str) do
    str
    |> String.graphemes()
    |> Enum.map(fn ch ->
      ch = if :rand.uniform(2) == 1, do: String.downcase(ch), else: ch

      case :rand.uniform(6) do
        1 -> " " <> ch
        2 -> "\t" <> ch
        3 -> "\n" <> ch
        _ -> ch
      end
    end)
    |> Enum.join()
  end

  defp mangle_recovery_code(code) do
    code
    |> String.graphemes()
    |> Enum.map(fn ch ->
      ch = if :rand.uniform(2) == 1, do: String.downcase(ch), else: ch

      case :rand.uniform(6) do
        1 -> " " <> ch
        2 -> "-" <> ch
        3 -> "_" <> ch
        _ -> ch
      end
    end)
    |> Enum.join()
  end
end
