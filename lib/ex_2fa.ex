defmodule Ex2FA do
  @moduledoc """
  A zero-dependency Elixir Two-Factor Authentication (2FA) library with full API
  compatibility for `nio_google_authenticator`.

  ## Features

    * **TOTP (RFC 6238)** - generate and validate time-based one-time passwords with
      configurable digits, intervals, hash algorithms (`:sha`, `:sha256`, `:sha512`),
      clock-skew windows, and replay protection (`:since` / `:last_used_at` / `:last_step`).
    * **HOTP (RFC 4226)** - counter-based one-time passwords with look-ahead window
      resynchronization.
    * **Provisioning URIs** - standard `otpauth://totp/...` and `otpauth://hotp/...`
      URIs via `otpauth_uri/3` and `hotp_uri/4`, plus `generate_url/3` for
      `nio_google_authenticator` compatibility.
    * **Recovery Codes** - generate, hash, and verify single-use backup codes via
      `Ex2FA.RecoveryCodes`.
    * **Ecto Integration** - optional `Ex2FA.Changeset` helpers matching
      `NioGoogleAuthenticator.Changeset`.

  ## Configuration

  You can configure a default issuer globally:

      config :ex_2fa, issuer: "MyApp"

  For seamless migration, if `:ex_2fa` does not have `:issuer` configured,
  `Ex2FA` automatically falls back to `Application.get_env(:nio_google_authenticator, :issuer)`.
  """

  alias Ex2FA.HOTP
  alias Ex2FA.QRCode
  alias Ex2FA.RecoveryCodes
  alias Ex2FA.TOTP
  alias Ex2FA.URI, as: OTPURI

  @default_secret_bytes 10

  @doc """
  Creates a cryptographically secure random Base32-encoded secret string.

  Defaults to 10 random bytes (80 bits / 16 Base32 characters) for exact
  compatibility with `nio_google_authenticator`. Pass `byte_length` (e.g., `20`
  for 160-bit RFC 4226 recommended secrets) to customize secret strength.

  ## Examples

      secret = Ex2FA.generate_secret()
      strong_secret = Ex2FA.generate_secret(20)

  """
  @spec generate_secret(pos_integer()) :: binary()
  def generate_secret(byte_length \\ @default_secret_bytes)
      when is_integer(byte_length) and byte_length > 0 do
    byte_length
    |> :crypto.strong_rand_bytes()
    |> Base.encode32(padding: false)
  end

  @doc """
  Generates a valid TOTP token string based on `secret`.

  Compatible with `NioGoogleAuthenticator.generate_token/1`. Accepts optional
  keyword options supported by `Ex2FA.TOTP.generate/2`.
  """
  @spec generate_token(binary(), [TOTP.option()]) :: binary()
  def generate_token(secret, options \\ []) do
    TOTP.generate(secret, options)
  end

  @doc """
  Creates a Google Charts QR code URL that includes `secret`, `label`, and `issuer`.

  Preserves exact compatibility with `NioGoogleAuthenticator.generate_url/2,3`.
  For new applications, prefer `otpauth_uri/3` with a local QR code renderer.
  """
  @spec generate_url(binary(), binary(), binary() | nil) :: binary()
  def generate_url(secret, label, issuer \\ default_issuer()) do
    OTPURI.legacy_google_qr_url(secret, label, issuer)
  end

  @doc """
  Generates a standard `otpauth://totp/...` provisioning URI suitable for QR
  code generation in modern authenticator apps.

  If `:issuer` is not specified in `options`, falls back to the configured
  default issuer (if any).
  """
  @spec otpauth_uri(binary(), binary(), [OTPURI.totp_option()]) :: binary()
  def otpauth_uri(secret, label, options \\ []) do
    options = Keyword.put_new(options, :issuer, default_issuer())
    OTPURI.totp(secret, label, options)
  end

  @doc """
  Generates a standard `otpauth://hotp/...` provisioning URI.
  """
  @spec hotp_uri(binary(), binary(), non_neg_integer(), [OTPURI.hotp_option()]) :: binary()
  def hotp_uri(secret, label, counter, options \\ []) do
    options = Keyword.put_new(options, :issuer, default_issuer())
    OTPURI.hotp(secret, label, counter, options)
  end

  @doc """
  Renders any `otpauth://` URI (or arbitrary text up to 271 bytes) as a compact
  Unicode terminal QR code suitable for `IO.puts/1`. See `Ex2FA.QRCode.to_terminal/2`.
  """
  @spec to_terminal_qr(binary(), [QRCode.terminal_option()]) :: binary()
  def to_terminal_qr(data, options \\ []) do
    QRCode.to_terminal(data, options)
  end

  @doc """
  Renders any `otpauth://` URI (or arbitrary text up to 271 bytes) as a
  standalone SVG string. See `Ex2FA.QRCode.to_svg/2`.
  """
  @spec to_svg_qr(binary(), [QRCode.svg_option()]) :: binary()
  def to_svg_qr(data, options \\ []) do
    QRCode.to_svg(data, options)
  end

  @doc """
  Validates a given TOTP `token` based on `secret`.

  Compatible with `NioGoogleAuthenticator.validate_token/2,3`.

  ## Options

    * `:token_length` (alias `:digits`) - default `6`
    * `:interval_length` (alias `:period`) - default `30`
    * `:window` - clock-skew tolerance in steps (`-window..+window`), default `0`
    * `:algorithm` (alias `:digest_method`) - `:sha` (`:sha1`), `:sha256`, or `:sha512`, default `:sha`
    * `:time` (alias `:timestamp`) - Unix timestamp, `DateTime`, or Erlang timestamp tuple
    * `:since` (alias `:last_used_at`) - replay protection timestamp
    * `:last_step` - replay protection last accepted time step

  Returns `{:ok, :pass}` if the token is valid, `{:error, :invalid_token}` if
  invalid, or `{:error, "Both secret and token must be strings"}` if either
  argument is not a binary.
  """
  @spec validate_token(term(), term(), [TOTP.option()]) ::
          {:ok, :pass} | {:error, :invalid_token} | {:error, binary()}
  def validate_token(secret, token, options \\ []) do
    TOTP.validate(secret, token, options)
  end

  @doc """
  Validates a TOTP `token` and returns `{:ok, matched_step}` on success, allowing
  callers to persist `matched_step` and pass it back via `:last_step` to prevent
  replay attacks.
  """
  @spec verify_token(binary(), binary(), [TOTP.option()]) ::
          {:ok, non_neg_integer()} | {:error, :invalid_token}
  def verify_token(secret, token, options \\ []) do
    TOTP.verify(secret, token, options)
  end

  @doc """
  Generates an HOTP token for `secret` and `counter`.
  """
  @spec generate_hotp(binary(), non_neg_integer(), [HOTP.option()]) :: binary()
  def generate_hotp(secret, counter, options \\ []) do
    HOTP.generate(secret, counter, options)
  end

  @doc """
  Validates an HOTP `token` against `secret` and `counter`, returning
  `{:ok, :pass}` or `{:error, :invalid_token}`.
  """
  @spec validate_hotp(term(), term(), term(), [HOTP.option()]) ::
          {:ok, :pass} | {:error, :invalid_token} | {:error, binary()}
  def validate_hotp(secret, token, counter, options \\ []) do
    HOTP.validate(secret, token, counter, options)
  end

  @doc """
  Verifies an HOTP `token` with optional look-ahead `:window` and returns
  `{:ok, matched_counter}` on success so the caller can advance the stored
  counter to `matched_counter + 1`.
  """
  @spec verify_hotp(binary(), binary(), non_neg_integer(), [HOTP.option()]) ::
          {:ok, non_neg_integer()} | {:error, :invalid_token}
  def verify_hotp(secret, token, counter, options \\ []) do
    HOTP.verify(secret, token, counter, options)
  end

  @doc """
  Generates a list of single-use recovery codes. See `Ex2FA.RecoveryCodes.generate/1`.
  """
  @spec generate_recovery_codes([RecoveryCodes.option()]) :: [binary()]
  def generate_recovery_codes(options \\ []) do
    RecoveryCodes.generate(options)
  end

  @doc """
  Validates a recovery `code` against a list of plaintext or hashed recovery
  codes and returns `{:ok, remaining_codes}` or `{:error, :invalid_code}`.
  """
  @spec validate_recovery_code(binary(), [binary()], [RecoveryCodes.validate_option()]) ::
          {:ok, [binary()]} | {:error, :invalid_code}
  def validate_recovery_code(code, codes, options \\ []) do
    RecoveryCodes.validate(code, codes, options)
  end

  defp default_issuer do
    Application.get_env(:ex_2fa, :issuer) ||
      Application.get_env(:nio_google_authenticator, :issuer)
  end
end
