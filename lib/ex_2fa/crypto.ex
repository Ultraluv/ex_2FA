defmodule Ex2FA.Crypto do
  @moduledoc false

  import Bitwise

  @type algorithm :: :sha | :sha256 | :sha512

  @doc """
  Decodes a secret according to the requested encoding (`:base32` or `:raw`).
  """
  @spec decode_secret(binary(), :base32 | :raw) :: {:ok, binary()} | {:error, :invalid_secret}
  def decode_secret(secret, :raw) when is_binary(secret) and byte_size(secret) > 0 do
    {:ok, secret}
  end

  def decode_secret(secret, :base32) when is_binary(secret) and byte_size(secret) > 0 do
    normalized =
      secret
      |> String.replace(~r/\s+/, "")
      |> String.upcase()
      |> String.trim_trailing("=")

    case Base.decode32(normalized, padding: false) do
      {:ok, decoded} when byte_size(decoded) > 0 -> {:ok, decoded}
      _ -> {:error, :invalid_secret}
    end
  end

  def decode_secret(_, _), do: {:error, :invalid_secret}

  @doc """
  Normalizes digest/algorithm option values to Erlang `:crypto` HMAC atoms.
  """
  @spec normalize_algorithm(atom()) :: {:ok, algorithm()} | {:error, :invalid_algorithm}
  def normalize_algorithm(:sha), do: {:ok, :sha}
  def normalize_algorithm(:sha1), do: {:ok, :sha}
  def normalize_algorithm(:sha256), do: {:ok, :sha256}
  def normalize_algorithm(:sha512), do: {:ok, :sha512}
  def normalize_algorithm(_), do: {:error, :invalid_algorithm}

  @doc """
  Constant-time binary comparison to prevent timing attacks.
  """
  @spec secure_compare(binary(), binary()) :: boolean()
  def secure_compare(left, right) when is_binary(left) and is_binary(right) do
    byte_size(left) == byte_size(right) and do_secure_compare(left, right, 0) == 0
  end

  def secure_compare(_, _), do: false

  defp do_secure_compare(<<x, left::binary>>, <<y, right::binary>>, acc) do
    do_secure_compare(left, right, acc ||| bxor(x, y))
  end

  defp do_secure_compare(<<>>, <<>>, acc), do: acc
end
