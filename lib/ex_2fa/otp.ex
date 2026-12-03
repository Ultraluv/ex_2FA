defmodule Ex2FA.OTP do
  @moduledoc """
  Unified OTP interface for dynamically switching between **TOTP** (RFC 6238)
  and **HOTP** (RFC 4226) using the same shared secret.

  Because TOTP and HOTP share the same Base32 secret format, you can persist
  a single `secret` alongside separate replay-protection state (`totp_last_step`
  and `hotp_counter`) and switch `mode: :totp | :hotp` at any time.

  ## Examples

      secret = Ex2FA.generate_secret(20)

      # TOTP mode (default)
      totp_code = Ex2FA.OTP.generate(secret, mode: :totp)
      {:ok, %{mode: :totp, last_step: step}} = Ex2FA.OTP.verify(secret, totp_code, mode: :totp)

      # Switch the same secret to HOTP mode
      hotp_code = Ex2FA.OTP.generate(secret, mode: :hotp, counter: 0)
      {:ok, %{mode: :hotp, matched_counter: 0, next_counter: 1}} =
        Ex2FA.OTP.verify(secret, hotp_code, mode: :hotp, counter: 0, window: 5)

  """

  alias Ex2FA.HOTP
  alias Ex2FA.QRCode
  alias Ex2FA.TOTP

  @type mode :: :totp | :hotp

  @type verify_ok ::
          %{mode: :totp, last_step: non_neg_integer()}
          | %{mode: :hotp, matched_counter: non_neg_integer(), next_counter: pos_integer()}

  @type verify_result :: {:ok, verify_ok()} | {:error, :invalid_token}

  @terminal_qr_keys [:quiet_zone, :dark, :light, :invert]
  @svg_qr_keys [:quiet_zone, :module_size, :dark_color, :light_color]

  @doc """
  Generates a TOTP or HOTP token for `secret` according to `:mode` (`:totp` default, or `:hotp`).

  For `mode: :hotp`, pass `:counter` (defaults to `0`). All other options are
  forwarded to `Ex2FA.TOTP.generate/2` or `Ex2FA.HOTP.generate/3`.
  """
  @spec generate(binary(), keyword()) :: binary()
  def generate(secret, options \\ []) when is_binary(secret) and is_list(options) do
    {mode, rest} = extract_mode!(options)

    case mode do
      :totp ->
        TOTP.generate(secret, rest)

      :hotp ->
        {counter, hotp_opts} = Keyword.pop(rest, :counter, 0)
        HOTP.generate(secret, counter, hotp_opts)
    end
  end

  @doc """
  Verifies a TOTP or HOTP `token` against `secret` and returns normalized
  state metadata so callers can persist replay-protection state cleanly:

    * `mode: :totp` -> `{:ok, %{mode: :totp, last_step: step}}`
    * `mode: :hotp` -> `{:ok, %{mode: :hotp, matched_counter: matched, next_counter: matched + 1}}`
    * Invalid token -> `{:error, :invalid_token}`

  """
  @spec verify(term(), term(), keyword()) :: verify_result()
  def verify(secret, token, options \\ []) when is_list(options) do
    {mode, rest} = extract_mode!(options)

    case mode do
      :totp ->
        case TOTP.verify(secret, token, rest) do
          {:ok, step} -> {:ok, %{mode: :totp, last_step: step}}
          {:error, :invalid_token} -> {:error, :invalid_token}
        end

      :hotp ->
        {counter, hotp_opts} = Keyword.pop(rest, :counter, 0)

        case HOTP.verify(secret, token, counter, hotp_opts) do
          {:ok, matched} ->
            {:ok, %{mode: :hotp, matched_counter: matched, next_counter: matched + 1}}

          {:error, :invalid_token} ->
            {:error, :invalid_token}
        end
    end
  end

  @doc """
  Validates a TOTP or HOTP `token` against `secret`, returning `{:ok, :pass}`,
  `{:error, :invalid_token}`, or a descriptive `{:error, message}` tuple for
  invalid input types.
  """
  @spec validate(term(), term(), keyword()) ::
          {:ok, :pass} | {:error, :invalid_token} | {:error, binary()}
  def validate(secret, token, options \\ []) when is_list(options) do
    {mode, rest} = extract_mode!(options)

    case mode do
      :totp ->
        TOTP.validate(secret, token, rest)

      :hotp ->
        {counter, hotp_opts} = Keyword.pop(rest, :counter, 0)
        HOTP.validate(secret, token, counter, hotp_opts)
    end
  end

  @doc """
  Generates an `otpauth://totp/...` or `otpauth://hotp/...` provisioning URI
  depending on `:mode` (`:totp` default, or `:hotp`).
  """
  @spec uri(binary(), binary(), keyword()) :: binary()
  def uri(secret, label, options \\ [])
      when is_binary(secret) and is_binary(label) and is_list(options) do
    {mode, rest} = extract_mode!(options)

    case mode do
      :totp ->
        Ex2FA.otpauth_uri(secret, label, rest)

      :hotp ->
        {counter, hotp_opts} = Keyword.pop(rest, :counter, 0)
        Ex2FA.hotp_uri(secret, label, counter, hotp_opts)
    end
  end

  @doc """
  Generates a terminal ASCII QR code directly for `secret` and `label` in the
  requested `:mode` (`:totp` or `:hotp`).

  Accepts both `uri/3` options (`:mode`, `:issuer`, `:counter`, `:algorithm`,
  `:digits`, `:period`) and `Ex2FA.QRCode.to_terminal/2` options (`:quiet_zone`,
  `:dark`, `:light`, `:invert`).
  """
  @spec to_terminal_qr(binary(), binary(), keyword()) :: binary()
  def to_terminal_qr(secret, label, options \\ [])
      when is_binary(secret) and is_binary(label) and is_list(options) do
    {qr_opts, uri_opts} = Keyword.split(options, @terminal_qr_keys)

    secret
    |> uri(label, uri_opts)
    |> QRCode.to_terminal(qr_opts)
  end

  @doc """
  Generates a standalone SVG QR code directly for `secret` and `label` in the
  requested `:mode` (`:totp` or `:hotp`).
  """
  @spec to_svg_qr(binary(), binary(), keyword()) :: binary()
  def to_svg_qr(secret, label, options \\ [])
      when is_binary(secret) and is_binary(label) and is_list(options) do
    {qr_opts, uri_opts} = Keyword.split(options, @svg_qr_keys)

    secret
    |> uri(label, uri_opts)
    |> QRCode.to_svg(qr_opts)
  end

  defp extract_mode!(options) do
    {mode, rest} = Keyword.pop(options, :mode, :totp)

    if mode in [:totp, :hotp] do
      {mode, rest}
    else
      raise ArgumentError, "mode must be :totp or :hotp, got: #{inspect(mode)}"
    end
  end
end
