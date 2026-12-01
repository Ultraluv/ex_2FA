defmodule Ex2FA.URI do
  @moduledoc """
  Generates standard Key URI Format (`otpauth://`) provisioning URIs for TOTP
  and HOTP authenticator apps (Google Authenticator, 1Password, Authy, etc.),
  as well as the legacy Google Charts QR URL compatible with `nio_google_authenticator`.
  """

  @type totp_option ::
          {:issuer, binary() | nil}
          | {:algorithm, :sha | :sha1 | :sha256 | :sha512}
          | {:digest_method, :sha | :sha1 | :sha256 | :sha512}
          | {:digits, pos_integer()}
          | {:token_length, pos_integer()}
          | {:period, pos_integer()}
          | {:interval_length, pos_integer()}

  @type hotp_option ::
          {:issuer, binary() | nil}
          | {:algorithm, :sha | :sha1 | :sha256 | :sha512}
          | {:digest_method, :sha | :sha1 | :sha256 | :sha512}
          | {:digits, pos_integer()}
          | {:token_length, pos_integer()}

  @doc """
  Generates a standard `otpauth://totp/...` provisioning URI.

  ## Options

    * `:issuer` - provider or service name (defaults to configured `:issuer` if omitted)
    * `:algorithm` (alias `:digest_method`) - `:sha` (`:sha1`), `:sha256`, or `:sha512` (included in URI when set to a non-default algorithm)
    * `:digits` (alias `:token_length`) - number of digits (included when not `6`)
    * `:period` (alias `:interval_length`) - time step in seconds (included when not `30`)

  ## Examples

      iex> Ex2FA.URI.totp("JBSWY3DPEHPK3PXP", "alice@example.com", issuer: "MyApp")
      "otpauth://totp/MyApp:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=MyApp"

  """
  @spec totp(binary(), binary(), [totp_option()]) :: binary()
  def totp(secret, label, options \\ [])
      when is_binary(secret) and is_binary(label) and is_list(options) do
    issuer = Keyword.get(options, :issuer)
    algorithm = Keyword.get(options, :digest_method, Keyword.get(options, :algorithm))
    digits = Keyword.get(options, :token_length, Keyword.get(options, :digits))
    period = Keyword.get(options, :interval_length, Keyword.get(options, :period))

    params =
      [{"secret", normalize_secret(secret)}]
      |> maybe_append_issuer(issuer)
      |> maybe_append_algorithm(algorithm)
      |> maybe_append_digits(digits)
      |> maybe_append_period(period)

    build_uri("totp", label, issuer, params)
  end

  @doc """
  Generates a standard `otpauth://hotp/...` provisioning URI.

  ## Options

    * `:issuer` - provider or service name
    * `:algorithm` (alias `:digest_method`) - `:sha` (`:sha1`), `:sha256`, or `:sha512`
    * `:digits` (alias `:token_length`) - number of digits (included when not `6`)

  """
  @spec hotp(binary(), binary(), non_neg_integer(), [hotp_option()]) :: binary()
  def hotp(secret, label, counter, options \\ [])
      when is_binary(secret) and is_binary(label) and is_integer(counter) and counter >= 0 and
             is_list(options) do
    issuer = Keyword.get(options, :issuer)
    algorithm = Keyword.get(options, :digest_method, Keyword.get(options, :algorithm))
    digits = Keyword.get(options, :token_length, Keyword.get(options, :digits))

    params =
      [{"secret", normalize_secret(secret)}, {"counter", Integer.to_string(counter)}]
      |> maybe_append_issuer(issuer)
      |> maybe_append_algorithm(algorithm)
      |> maybe_append_digits(digits)

    build_uri("hotp", label, issuer, params)
  end

  @doc """
  Generates the Google Charts QR code URL in the exact format produced by
  `nio_google_authenticator`.

  > Note: Google deprecated the `chart.googleapis.com` QR endpoint. For new
  > applications, prefer `Ex2FA.otpauth_uri/3` paired with a local QR code
  > library such as `eqrcode`.
  """
  @spec legacy_google_qr_url(binary(), binary(), binary() | nil) :: binary()
  def legacy_google_qr_url(secret, label, issuer) do
    "https://chart.googleapis.com/chart?cht=qr&chs=200x200&chl=" <>
      URI.encode_www_form("otpauth://totp/#{label}?issuer=#{issuer}&secret=#{secret}")
  end

  defp build_uri(type, label, issuer, params) do
    encoded_label = format_label(label, issuer)
    query = URI.encode_query(params, :rfc3986)
    "otpauth://#{type}/#{encoded_label}?#{query}"
  end

  defp format_label(label, issuer) when is_binary(issuer) and issuer != "" do
    prefix = "#{issuer}:"

    account =
      if String.starts_with?(label, prefix) do
        String.replace_prefix(label, prefix, "")
      else
        label
      end

    "#{encode_label_part(issuer)}:#{encode_label_part(account)}"
  end

  defp format_label(label, _issuer), do: encode_label_part(label)

  defp encode_label_part(part), do: URI.encode(part, &URI.char_unreserved?/1)

  defp normalize_secret(secret) do
    normalized =
      secret
      |> String.replace(~r/\s+/, "")
      |> String.upcase()
      |> String.trim_trailing("=")

    if normalized == "" do
      raise ArgumentError, "secret must not be empty"
    end

    normalized
  end

  defp maybe_append_issuer(params, nil), do: params
  defp maybe_append_issuer(params, ""), do: params

  defp maybe_append_issuer(params, issuer) when is_binary(issuer) do
    params ++ [{"issuer", issuer}]
  end

  defp maybe_append_issuer(_params, other) do
    raise ArgumentError, "issuer must be a string or nil, got: #{inspect(other)}"
  end

  defp maybe_append_algorithm(params, nil), do: params
  defp maybe_append_algorithm(params, :sha), do: params
  defp maybe_append_algorithm(params, :sha1), do: params
  defp maybe_append_algorithm(params, :sha256), do: params ++ [{"algorithm", "SHA256"}]
  defp maybe_append_algorithm(params, :sha512), do: params ++ [{"algorithm", "SHA512"}]

  defp maybe_append_algorithm(_params, other) do
    raise ArgumentError, "unsupported algorithm: #{inspect(other)}"
  end

  defp maybe_append_digits(params, nil), do: params
  defp maybe_append_digits(params, 6), do: params

  defp maybe_append_digits(params, digits)
       when is_integer(digits) and digits >= 1 and digits <= 10 do
    params ++ [{"digits", Integer.to_string(digits)}]
  end

  defp maybe_append_digits(_params, other) do
    raise ArgumentError, "digits must be an integer between 1 and 10, got: #{inspect(other)}"
  end

  defp maybe_append_period(params, nil), do: params
  defp maybe_append_period(params, 30), do: params

  defp maybe_append_period(params, period) when is_integer(period) and period > 0 do
    params ++ [{"period", Integer.to_string(period)}]
  end

  defp maybe_append_period(_params, other) do
    raise ArgumentError, "period must be a positive integer, got: #{inspect(other)}"
  end
end
