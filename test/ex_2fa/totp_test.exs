defmodule Ex2FA.TOTPTest do
  use ExUnit.Case, async: true

  alias Ex2FA.TOTP

  # RFC 6238 Appendix B test secrets
  @sha1_secret "12345678901234567890"
  @sha256_secret "12345678901234567890123456789012"
  @sha512_secret "1234567890123456789012345678901234567890123456789012345678901234"

  @rfc_vectors [
    {59, "94287082", "46119246", "90693936"},
    {1_111_111_109, "07081804", "68084774", "25091201"},
    {1_111_111_111, "14050471", "67062674", "99943326"},
    {1_234_567_890, "89005924", "91819424", "93441116"},
    {2_000_000_000, "69279037", "90698825", "38618901"},
    {20_000_000_000, "65353130", "77737706", "47863826"}
  ]

  describe "RFC 6238 Appendix B test vectors" do
    test "matches SHA1, SHA256, and SHA512 8-digit vectors" do
      for {time, expected_sha1, expected_sha256, expected_sha512} <- @rfc_vectors do
        assert TOTP.generate(@sha1_secret,
                 time: time,
                 digits: 8,
                 algorithm: :sha,
                 secret_encoding: :raw
               ) == expected_sha1

        assert TOTP.generate(@sha256_secret,
                 time: time,
                 digits: 8,
                 algorithm: :sha256,
                 secret_encoding: :raw
               ) == expected_sha256

        assert TOTP.generate(@sha512_secret,
                 time: time,
                 digits: 8,
                 algorithm: :sha512,
                 secret_encoding: :raw
               ) == expected_sha512
      end
    end
  end

  describe "time input formats" do
    test "accepts DateTime, NaiveDateTime, and Erlang timestamp tuples" do
      secret = "JBSWY3DPEHPK3PXP"
      dt = DateTime.from_unix!(1_700_000_000)
      ndt = DateTime.to_naive(dt)
      erlang_ts = {1700, 0, 0}

      t_int = TOTP.generate(secret, time: 1_700_000_000)
      t_dt = TOTP.generate(secret, time: dt)
      t_ndt = TOTP.generate(secret, time: ndt)
      t_erl = TOTP.generate(secret, time: erlang_ts)

      assert t_int == t_dt
      assert t_int == t_ndt
      assert t_int == t_erl
      assert {:error, :invalid_token} == TOTP.validate(secret, t_int, time: ndt, since: ndt)
    end
  end

  describe "window and replay protection" do
    test "accepts tokens within +/- window steps" do
      secret = "JBSWY3DPEHPK3PXP"
      base_time = 1_700_000_010
      step = TOTP.time_step(base_time)

      prev_token = TOTP.generate(secret, time: base_time - 30)
      next_token = TOTP.generate(secret, time: base_time + 30)

      assert {:ok, prev_step} = TOTP.verify(secret, prev_token, time: base_time, window: 1)
      assert prev_step == step - 1

      assert {:ok, next_step} = TOTP.verify(secret, next_token, time: base_time, window: 1)
      assert next_step == step + 1
    end

    test "prevents replay using :last_step" do
      secret = "JBSWY3DPEHPK3PXP"
      base_time = 1_700_000_010
      token = TOTP.generate(secret, time: base_time)

      assert {:ok, matched_step} = TOTP.verify(secret, token, time: base_time, window: 1)

      # Reusing the same token with last_step: matched_step is rejected
      assert {:error, :invalid_token} ==
               TOTP.verify(secret, token, time: base_time, window: 1, last_step: matched_step)

      # Token from an earlier step is also rejected
      prev_token = TOTP.generate(secret, time: base_time - 30)

      assert {:error, :invalid_token} ==
               TOTP.verify(secret, prev_token,
                 time: base_time,
                 window: 1,
                 last_step: matched_step
               )

      # Next step token is accepted
      next_token = TOTP.generate(secret, time: base_time + 30)

      assert {:ok, next_step} =
               TOTP.verify(secret, next_token,
                 time: base_time + 30,
                 window: 1,
                 last_step: matched_step
               )

      assert next_step == matched_step + 1
    end

    test "prevents replay using :since / :last_used_at" do
      secret = "JBSWY3DPEHPK3PXP"
      t1 = 1_700_000_010
      token1 = TOTP.generate(secret, time: t1)

      assert {:ok, :pass} == TOTP.validate(secret, token1, time: t1)
      assert {:error, :invalid_token} == TOTP.validate(secret, token1, time: t1 + 5, since: t1)

      assert {:error, :invalid_token} ==
               TOTP.validate(secret, token1, time: t1 + 5, last_used_at: DateTime.from_unix!(t1))

      t2 = t1 + 30
      token2 = TOTP.generate(secret, time: t2)
      assert {:ok, :pass} == TOTP.validate(secret, token2, time: t2, since: t1)
    end

    test "combines :last_step and :since using the stricter bound" do
      secret = "JBSWY3DPEHPK3PXP"
      t = 1_700_000_010
      step = TOTP.time_step(t)
      token = TOTP.generate(secret, time: t)

      assert {:error, :invalid_token} ==
               TOTP.verify(secret, token, time: t, last_step: step - 2, since: t)

      assert {:error, :invalid_token} ==
               TOTP.verify(secret, token, time: t, last_step: step, since: t - 60)
    end

    test "supports :timestamp alias and :addwindow offset" do
      secret = "JBSWY3DPEHPK3PXP"
      t = 1_700_000_010
      next_token = TOTP.generate(secret, timestamp: t, addwindow: 1)

      assert next_token == TOTP.generate(secret, time: t + 30)
      assert {:ok, _} = TOTP.verify(secret, next_token, timestamp: t, addwindow: 1)
    end

    test "raises ArgumentError on invalid options or out-of-range computed step" do
      secret = "JBSWY3DPEHPK3PXP"

      assert_raise ArgumentError, ~r/64-bit unsigned integer/, fn ->
        TOTP.generate(secret, time: 0, addwindow: -1)
      end

      assert_raise ArgumentError, ~r/64-bit unsigned integer/, fn ->
        TOTP.generate(secret, time: -10, interval_length: 30)
      end

      assert_raise ArgumentError, ~r/64-bit unsigned integer/, fn ->
        TOTP.generate(secret, time: 0x10000000000000000 * 30, interval_length: 30)
      end

      assert TOTP.time_step(-10, 30) == -1

      assert_raise ArgumentError, ~r/token_length/, fn ->
        TOTP.generate(secret, token_length: 12)
      end

      assert_raise ArgumentError, ~r/token_length/, fn ->
        TOTP.verify(secret, "123456", token_length: 12)
      end

      assert_raise ArgumentError, ~r/interval_length/, fn ->
        TOTP.generate(secret, interval_length: 0)
      end

      assert_raise ArgumentError, ~r/addwindow/, fn ->
        TOTP.generate(secret, addwindow: "1")
      end

      assert_raise ArgumentError, ~r/last_step/, fn ->
        TOTP.verify(secret, "123456", last_step: "100")
      end

      assert_raise ArgumentError, ~r/invalid time value/, fn ->
        TOTP.generate(secret, time: "2026-01-01")
      end
    end

    test "returns :invalid_token when computed step window is entirely negative or inputs are non-binary" do
      secret = "JBSWY3DPEHPK3PXP"

      assert {:error, :invalid_token} ==
               TOTP.verify(secret, "123456", time: 0, addwindow: -5, window: 1)

      assert {:error, :invalid_token} == TOTP.verify(nil, "123456")
      assert {:error, :invalid_token} == TOTP.verify(secret, 123_456)
      assert is_integer(TOTP.time_step())

      live_token = TOTP.generate(secret)
      assert {:ok, :pass} == TOTP.validate(secret, live_token)
    end
  end
end
