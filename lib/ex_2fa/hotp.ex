defmodule Ex2FA.HOTP do
  @moduledoc """
  RFC 4226 HMAC-based One-Time Password (HOTP) implementation in pure Elixir.
  """

  import Bitwise

  alias Ex2FA.Crypto

  @default_token_length 6
  @default_algorithm :sha
  @default_encoding :base32
  @max_counter 0xFFFFFFFFFFFFFFFF

  @type option ::
          {:token_length, pos_integer()}
          | {:digits, pos_integer()}
          | {:algorithm, :sha | :sha1 | :sha256 | :sha512}
          | {:digest_method, :sha | :sha1 | :sha256 | :sha512}
          | {:secret_encoding, :base32 | :raw}
          | {:window, non_neg_integer()}

  @doc """
  Generates an HOTP token string for the given `secret` and `counter`.

  ## Options

    * `:token_length` (alias `:digits`) - number of digits in the generated token (default: `6`)
    * `:algorithm` (alias `:digest_method`) - HMAC hash algorithm: `:sha` (`:sha1`), `:sha256`, or `:sha512` (default: `:sha`)
    * `:secret_encoding` - `:base32` (default) or `:raw`

  ## Examples

      iex> Ex2FA.HOTP.generate("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 0)
      "755224"

  """
  @spec generate(binary(), non_neg_integer(), [option()]) :: binary()
  def generate(secret, counter, options \\ [])
      when is_binary(secret) and is_integer(counter) and counter >= 0 and counter <= @max_counter and
             is_list(options) do
    token_length = extract_token_length(options)
    encoding = Keyword.get(options, :secret_encoding, @default_encoding)

    with {:ok, key} <- Crypto.decode_secret(secret, encoding),
         {:ok, algorithm} <- extract_algorithm(options) do
      compute_hotp(key, counter, algorithm, token_length)
    else
      {:error, :invalid_secret} -> raise ArgumentError, "invalid #{encoding} secret"
      {:error, :invalid_algorithm} -> raise ArgumentError, "unsupported digest algorithm"
    end
  end

  @doc """
  Validates an HOTP `token` against `secret` starting at `counter`.

  Supports look-ahead resynchronization via the `:window` option (default: `0`),
  which checks counters from `counter` through `counter + window`.

  Returns `{:ok, matched_counter}` when valid, or `{:error, :invalid_token}` otherwise.
  """
  @spec verify(binary(), binary(), non_neg_integer(), [option()]) ::
          {:ok, non_neg_integer()} | {:error, :invalid_token}
  def verify(secret, token, counter, options \\ [])

  def verify(secret, token, counter, options)
      when is_binary(secret) and is_binary(token) and is_integer(counter) and counter >= 0 and
             counter <= @max_counter and is_list(options) do
    token_length = extract_token_length(options)
    window = Keyword.get(options, :window, 0)
    encoding = Keyword.get(options, :secret_encoding, @default_encoding)

    if is_integer(window) and window >= 0 and byte_size(token) == token_length do
      with {:ok, key} <- Crypto.decode_secret(secret, encoding),
           {:ok, algorithm} <- extract_algorithm(options) do
        end_counter = min(counter + window, @max_counter)

        match =
          Enum.reduce(counter..end_counter, nil, fn candidate_counter, acc ->
            expected = compute_hotp(key, candidate_counter, algorithm, token_length)

            if Crypto.secure_compare(expected, token) and is_nil(acc) do
              candidate_counter
            else
              acc
            end
          end)

        case match do
          nil -> {:error, :invalid_token}
          matched_counter -> {:ok, matched_counter}
        end
      else
        _ -> {:error, :invalid_token}
      end
    else
      {:error, :invalid_token}
    end
  end

  def verify(_, _, _, _), do: {:error, :invalid_token}

  @doc """
  Validates an HOTP `token` against `secret` and `counter`, returning
  `{:ok, :pass}` or `{:error, :invalid_token}`.
  """
  @spec validate(term(), term(), term(), [option()]) ::
          {:ok, :pass} | {:error, :invalid_token} | {:error, binary()}
  def validate(secret, token, counter, options \\ [])

  def validate(secret, token, counter, options)
      when is_binary(secret) and is_binary(token) and is_integer(counter) and counter >= 0 and
             counter <= @max_counter do
    case verify(secret, token, counter, options) do
      {:ok, _matched_counter} -> {:ok, :pass}
      {:error, :invalid_token} -> {:error, :invalid_token}
    end
  end

  def validate(_, _, counter, _)
      when not is_integer(counter) or counter < 0 or counter > @max_counter do
    {:error, "Counter must be a non-negative 64-bit integer"}
  end

  def validate(_, _, _, _) do
    {:error, "Both secret and token must be strings"}
  end

  @doc false
  @spec compute_hotp(binary(), non_neg_integer(), Crypto.algorithm(), pos_integer()) :: binary()
  def compute_hotp(key, counter, algorithm, token_length) do
    hmac = :crypto.mac(:hmac, algorithm, key, <<counter::unsigned-big-integer-size(64)>>)
    offset = :binary.last(hmac) &&& 0x0F
    <<_::binary-size(^offset), _::1, code::31, _::binary>> = hmac

    code
    |> rem(Integer.pow(10, token_length))
    |> Integer.to_string()
    |> String.pad_leading(token_length, "0")
  end

  defp extract_token_length(options) do
    length =
      Keyword.get(options, :token_length, Keyword.get(options, :digits, @default_token_length))

    if is_integer(length) and length > 0 and length <= 10 do
      length
    else
      raise ArgumentError, "token_length must be an integer between 1 and 10"
    end
  end

  defp extract_algorithm(options) do
    options
    |> Keyword.get(:digest_method, Keyword.get(options, :algorithm, @default_algorithm))
    |> Crypto.normalize_algorithm()
  end
end
