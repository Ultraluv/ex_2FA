defmodule Ex2FA.HOTPTest do
  use ExUnit.Case, async: true
  doctest Ex2FA.HOTP

  alias Ex2FA.HOTP

  # RFC 4226 Appendix D test vectors
  # Raw secret: "12345678901234567890"
  # Base32 secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
  @rfc_raw_secret "12345678901234567890"
  @rfc_base32_secret "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

  @rfc_vectors [
    {0, "755224"},
    {1, "287082"},
    {2, "359152"},
    {3, "969429"},
    {4, "338314"},
    {5, "254676"},
    {6, "287922"},
    {7, "162583"},
    {8, "399871"},
    {9, "520489"}
  ]

  describe "RFC 4226 Appendix D test vectors" do
    test "matches all 10 official counters with Base32 secret" do
      for {counter, expected} <- @rfc_vectors do
        assert HOTP.generate(@rfc_base32_secret, counter) == expected
      end
    end

    test "matches all 10 official counters with raw binary secret" do
      for {counter, expected} <- @rfc_vectors do
        assert HOTP.generate(@rfc_raw_secret, counter, secret_encoding: :raw) == expected
      end
    end
  end

  describe "verify/4 and validate/4" do
    test "verifies exact counter match" do
      assert {:ok, 0} == HOTP.verify(@rfc_base32_secret, "755224", 0)
      assert {:ok, :pass} == HOTP.validate(@rfc_base32_secret, "755224", 0)
    end

    test "supports look-ahead resynchronization window" do
      assert {:error, :invalid_token} == HOTP.verify(@rfc_base32_secret, "969429", 0)
      assert {:ok, 3} == HOTP.verify(@rfc_base32_secret, "969429", 0, window: 5)
    end

    test "rejects invalid token and out-of-window counter" do
      assert {:error, :invalid_token} == HOTP.verify(@rfc_base32_secret, "999999", 0, window: 5)
      assert {:error, :invalid_token} == HOTP.verify(@rfc_base32_secret, "969429", 0, window: 2)
    end

    test "accepts lowercase and padded Base32 secrets" do
      padded_lower = "gezdgnbvgy3tqojqgezdgnbvgy3tqojq===="
      assert "755224" == HOTP.generate(padded_lower, 0)
    end

    test "raises ArgumentError on invalid secret, algorithm, or token_length" do
      assert_raise ArgumentError, ~r/invalid base32 secret/, fn ->
        HOTP.generate("!!!NOT_BASE32!!!", 0)
      end

      assert_raise ArgumentError, ~r/unsupported digest algorithm/, fn ->
        HOTP.generate(@rfc_base32_secret, 0, algorithm: :md5)
      end

      assert_raise ArgumentError, ~r/token_length/, fn ->
        HOTP.generate(@rfc_base32_secret, 0, token_length: 0)
      end

      assert_raise ArgumentError, ~r/token_length/, fn ->
        HOTP.generate(@rfc_base32_secret, 0, token_length: 11)
      end
    end

    test "rejects counters outside 64-bit unsigned range and prevents window wraparound" do
      max_u64 = 0xFFFFFFFFFFFFFFFF
      overflow = max_u64 + 1
      assert {:error, :invalid_token} == HOTP.verify(@rfc_base32_secret, "755224", overflow)

      assert {:error, "Counter must be a non-negative 64-bit integer"} ==
               HOTP.validate(@rfc_base32_secret, "755224", overflow)

      # Token for counter 0 MUST NOT be accepted at max_u64 with window > 0
      zero_token = HOTP.generate(@rfc_base32_secret, 0)

      assert {:error, :invalid_token} ==
               HOTP.verify(@rfc_base32_secret, zero_token, max_u64, window: 5)

      # Token for max_u64 itself is still accepted
      max_token = HOTP.generate(@rfc_base32_secret, max_u64)
      assert {:ok, ^max_u64} = HOTP.verify(@rfc_base32_secret, max_token, max_u64, window: 5)
    end
  end
end
