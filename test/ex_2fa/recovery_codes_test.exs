defmodule Ex2FA.RecoveryCodesTest do
  use ExUnit.Case, async: true

  alias Ex2FA.RecoveryCodes

  describe "generate/1" do
    test "generates 10 unique codes formatted as XXXX-XXXX by default" do
      codes = RecoveryCodes.generate()

      assert length(codes) == 10
      assert length(Enum.uniq(codes)) == 10

      for code <- codes do
        assert code =~ ~r/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/
      end
    end

    test "supports custom count, groups, group_length, separator, and alphabet" do
      codes =
        RecoveryCodes.generate(
          count: 5,
          groups: 3,
          group_length: 3,
          separator: "_",
          alphabet: "0123456789ABCDEF"
        )

      assert length(codes) == 5

      for code <- codes do
        assert code =~ ~r/^[0-9A-F]{3}_[0-9A-F]{3}_[0-9A-F]{3}$/
      end
    end

    test "handles duplicate retries and unbiased rejection sampling for non-power-of-two alphabets" do
      # Exhausting all 16 combinations guarantees duplicate retries in generate_unique/7 (>99.9999%)
      all_16 = RecoveryCodes.generate(count: 16, groups: 1, group_length: 4, alphabet: "AB")
      assert length(all_16) == 16
      assert length(Enum.uniq(all_16)) == 16

      # 37-char alphabet has limit = 222 (~13.3% rejection rate per byte), exercising rejection sampling
      alphabet_37 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ!"

      codes =
        RecoveryCodes.generate(
          count: 4,
          groups: 4,
          group_length: 8,
          alphabet: alphabet_37
        )

      assert length(codes) == 4
    end
  end

  describe "hash/1, hash_all/1, and validate/3" do
    test "validates plaintext codes with flexible formatting and consumes used code" do
      codes = ["7K9M-2XPQ", "B4N8-W3RT", "C5P2-H9VY"]

      assert {:ok, remaining} = RecoveryCodes.validate("7k9m 2xpq", codes)
      assert remaining == ["B4N8-W3RT", "C5P2-H9VY"]

      # Reusing the same code fails
      assert {:error, :invalid_code} == RecoveryCodes.validate("7K9M-2XPQ", remaining)
    end

    test "validates hashed codes automatically and consumes used hash" do
      codes = RecoveryCodes.generate(count: 3)
      hashed = RecoveryCodes.hash_all(codes)

      [first, second, third] = codes
      [_first_hash, second_hash, third_hash] = hashed

      assert {:ok, remaining} = RecoveryCodes.validate(String.downcase(first), hashed)
      assert remaining == [second_hash, third_hash]

      assert {:error, :invalid_code} == RecoveryCodes.validate(first, remaining)
      assert {:ok, [^third_hash]} = RecoveryCodes.validate(second, remaining)
      assert {:ok, []} = RecoveryCodes.validate(third, [third_hash])
    end

    test "rejects empty or invalid codes" do
      codes = RecoveryCodes.generate(count: 2)
      assert {:error, :invalid_code} == RecoveryCodes.validate("", codes)
      assert {:error, :invalid_code} == RecoveryCodes.validate("---", codes)
      assert {:error, :invalid_code} == RecoveryCodes.validate("ZZZZ-ZZZZ", codes)
    end

    test "supports explicit :hashed true/false modes and ignores non-binary entries in stored list" do
      codes = RecoveryCodes.generate(count: 2)
      hashed = RecoveryCodes.hash_all(codes)
      [first, second] = codes
      [_first_hash, second_hash] = hashed

      assert {:ok, [second]} == RecoveryCodes.validate(first, codes, hashed: false)
      assert {:error, :invalid_code} == RecoveryCodes.validate(first, codes, hashed: true)

      assert {:ok, [nil, 123, ^second_hash]} =
               RecoveryCodes.validate(first, [nil, 123 | hashed], hashed: true)

      assert_raise ArgumentError, ~r/hashed option/, fn ->
        RecoveryCodes.validate(first, codes, hashed: :bogus)
      end
    end

    test "raises ArgumentError on invalid generate options or exhausted combination space" do
      assert_raise ArgumentError, ~r/count must be a positive integer/, fn ->
        RecoveryCodes.generate(count: 0)
      end

      assert_raise ArgumentError, ~r/groups must be a positive integer/, fn ->
        RecoveryCodes.generate(groups: 0)
      end

      assert_raise ArgumentError, ~r/group_length must be a positive integer/, fn ->
        RecoveryCodes.generate(group_length: 0)
      end

      assert_raise ArgumentError, ~r/separator must be a binary/, fn ->
        RecoveryCodes.generate(separator: :dash)
      end

      assert_raise ArgumentError, ~r/ASCII binary/, fn ->
        RecoveryCodes.generate(alphabet: "A")
      end

      assert_raise ArgumentError, ~r/printable ASCII/, fn ->
        RecoveryCodes.generate(alphabet: "你好世界")
      end

      assert_raise ArgumentError, ~r/printable ASCII/, fn ->
        RecoveryCodes.generate(alphabet: "AB-CD")
      end

      assert_raise ArgumentError, ~r/unique/, fn ->
        RecoveryCodes.generate(alphabet: "aAbB")
      end

      assert_raise ArgumentError, ~r/maximum unique/, fn ->
        RecoveryCodes.generate(count: 5, groups: 1, group_length: 2, alphabet: "AB")
      end
    end
  end
end
