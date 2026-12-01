defmodule Ex2FA.RecoveryCodes do
  @moduledoc """
  Generates, hashes, and validates single-use 2FA recovery (backup) codes.

  By default, generates 10 codes formatted as `XXXX-XXXX` using Crockford
  Base32 characters (`0-9`, `A-Z` excluding `I`, `L`, `O`, `U`) for high
  readability and 40 bits of entropy per code.
  """

  alias Ex2FA.Crypto

  @default_alphabet "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
  @default_count 10
  @default_groups 2
  @default_group_length 4
  @default_separator "-"
  @hash_prefix "sha256:"

  @type option ::
          {:count, pos_integer()}
          | {:groups, pos_integer()}
          | {:group_length, pos_integer()}
          | {:separator, binary()}
          | {:alphabet, binary()}

  @type validate_option :: {:hashed, :auto | boolean()}

  @doc """
  Generates a list of unique recovery codes.

  ## Options

    * `:count` - number of recovery codes to generate (default: `10`)
    * `:groups` - number of character groups per code (default: `2`)
    * `:group_length` - characters per group (default: `4`)
    * `:separator` - separator between groups (default: `"-"`)
    * `:alphabet` - ASCII character set to draw from (default: Crockford Base32)

  ## Examples

      codes = Ex2FA.RecoveryCodes.generate()
      #=> ["7K9M-2XPQ", "B4N8-W3RT", ...]

  """
  @spec generate([option()]) :: [binary()]
  def generate(options \\ []) when is_list(options) do
    count = Keyword.get(options, :count, @default_count)
    groups = Keyword.get(options, :groups, @default_groups)
    group_length = Keyword.get(options, :group_length, @default_group_length)
    separator = Keyword.get(options, :separator, @default_separator)
    alphabet = Keyword.get(options, :alphabet, @default_alphabet)

    validate_generate_options!(count, groups, group_length, separator, alphabet)

    generate_unique(count, groups, group_length, separator, alphabet, %{}, [])
  end

  @doc """
  Hashes a recovery code using SHA-256 after normalization so that codes can
  be safely persisted in a database without storing plaintext values.
  """
  @spec hash(binary()) :: binary()
  def hash(code) when is_binary(code) do
    digest =
      code
      |> normalize()
      |> then(&:crypto.hash(:sha256, &1))
      |> Base.encode16(case: :lower)

    @hash_prefix <> digest
  end

  @doc """
  Hashes a list of recovery codes with `hash/1`.
  """
  @spec hash_all([binary()]) :: [binary()]
  def hash_all(codes) when is_list(codes) do
    Enum.map(codes, &hash/1)
  end

  @doc """
  Validates a user-submitted recovery `code` against a list of stored `codes`
  (either plaintext or hashed via `hash/1`).

  Input normalization strips whitespace, hyphens, and underscores and ignores
  letter case. Comparisons use constant-time equality.

  Returns `{:ok, remaining_codes}` with the matched code removed (enforcing
  single-use semantics), or `{:error, :invalid_code}` if no match is found.

  ## Options

    * `:hashed` - `:auto` (default, detects `"sha256:"`-prefixed entries), `true`, or `false`

  """
  @spec validate(binary(), [binary()], [validate_option()]) ::
          {:ok, [binary()]} | {:error, :invalid_code}
  def validate(code, codes, options \\ [])

  def validate(code, codes, options)
      when is_binary(code) and is_list(codes) and is_list(options) do
    normalized_input = normalize(code)

    if normalized_input == "" do
      {:error, :invalid_code}
    else
      hashed_mode = Keyword.get(options, :hashed, :auto)

      unless hashed_mode in [:auto, true, false] do
        raise ArgumentError, "hashed option must be :auto, true, or false"
      end

      hashed_input = hash(normalized_input)

      {matched?, remaining_reversed} =
        Enum.reduce(codes, {false, []}, fn stored, {found?, acc} ->
          is_match? =
            if is_binary(stored) do
              match_entry?(normalized_input, hashed_input, stored, hashed_mode)
            else
              false
            end

          if is_match? and not found? do
            {true, acc}
          else
            {found?, [stored | acc]}
          end
        end)

      if matched? do
        {:ok, Enum.reverse(remaining_reversed)}
      else
        {:error, :invalid_code}
      end
    end
  end

  def validate(_, _, _), do: {:error, :invalid_code}

  @doc """
  Normalizes a recovery code by removing whitespace, hyphens, and underscores,
  and converting to uppercase.
  """
  @spec normalize(binary()) :: binary()
  def normalize(code) when is_binary(code) do
    code
    |> String.replace(~r/[\s\-_]+/, "")
    |> String.upcase()
  end

  defp match_entry?(_normalized_input, hashed_input, stored, true) do
    Crypto.secure_compare(hashed_input, stored)
  end

  defp match_entry?(normalized_input, _hashed_input, stored, false) do
    Crypto.secure_compare(normalized_input, normalize(stored))
  end

  defp match_entry?(normalized_input, hashed_input, stored, :auto) do
    if String.starts_with?(stored, @hash_prefix) do
      Crypto.secure_compare(hashed_input, stored)
    else
      Crypto.secure_compare(normalized_input, normalize(stored))
    end
  end

  defp generate_unique(0, _groups, _group_length, _separator, _alphabet, _seen, acc) do
    Enum.reverse(acc)
  end

  defp generate_unique(remaining, groups, group_length, separator, alphabet, seen, acc) do
    code = generate_one(groups, group_length, separator, alphabet)

    if Map.has_key?(seen, code) do
      generate_unique(remaining, groups, group_length, separator, alphabet, seen, acc)
    else
      generate_unique(
        remaining - 1,
        groups,
        group_length,
        separator,
        alphabet,
        Map.put(seen, code, true),
        [code | acc]
      )
    end
  end

  defp generate_one(groups, group_length, separator, alphabet) do
    1..groups
    |> Enum.map(fn _ -> random_chars(group_length, alphabet) end)
    |> Enum.join(separator)
  end

  defp random_chars(length, alphabet) do
    alphabet_size = byte_size(alphabet)
    # Rejection sampling threshold to avoid modulo bias for any alphabet size <= 256
    limit = 256 - rem(256, alphabet_size)

    1..length
    |> Enum.map(fn _ ->
      index = unbiased_random_byte(alphabet_size, limit)
      :binary.at(alphabet, index)
    end)
    |> IO.iodata_to_binary()
  end

  defp unbiased_random_byte(alphabet_size, limit) do
    <<byte>> = :crypto.strong_rand_bytes(1)

    if byte < limit do
      rem(byte, alphabet_size)
    else
      unbiased_random_byte(alphabet_size, limit)
    end
  end

  defp validate_generate_options!(count, groups, group_length, separator, alphabet) do
    unless is_integer(count) and count > 0 do
      raise ArgumentError, "count must be a positive integer"
    end

    unless is_integer(groups) and groups > 0 do
      raise ArgumentError, "groups must be a positive integer"
    end

    unless is_integer(group_length) and group_length > 0 do
      raise ArgumentError, "group_length must be a positive integer"
    end

    unless is_binary(separator) do
      raise ArgumentError, "separator must be a binary"
    end

    unless is_binary(alphabet) and byte_size(alphabet) >= 2 and byte_size(alphabet) <= 256 do
      raise ArgumentError, "alphabet must be an ASCII binary with 2..256 characters"
    end

    bytes = :binary.bin_to_list(alphabet)

    unless Enum.all?(bytes, &(&1 in 33..126 and &1 not in [?-, ?_])) do
      raise ArgumentError,
            "alphabet must contain only printable ASCII characters excluding '-', '_', and whitespace"
    end

    normalized_bytes = alphabet |> String.upcase() |> :binary.bin_to_list()

    unless length(Enum.uniq(normalized_bytes)) == length(normalized_bytes) do
      raise ArgumentError, "alphabet characters must be unique (case-insensitive)"
    end

    unless enough_combinations?(count, byte_size(alphabet), groups * group_length) do
      raise ArgumentError, "count exceeds maximum unique recovery code combinations"
    end
  end

  defp enough_combinations?(count, alphabet_size, total_chars) do
    Enum.reduce_while(1..total_chars, 1, fn _, acc ->
      next = acc * alphabet_size
      if next >= count, do: {:halt, next}, else: {:cont, next}
    end) >= count
  end
end
