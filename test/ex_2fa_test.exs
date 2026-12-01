defmodule Ex2FATest do
  use ExUnit.Case, async: false

  describe "generate_secret/0,1 (nio_google_authenticator compatible)" do
    test "generates a 16-character uppercase Base32 string by default (10 bytes)" do
      secret = Ex2FA.generate_secret()

      assert is_binary(secret)
      assert byte_size(secret) == 16
      assert {:ok, decoded} = Base.decode32(secret, padding: false)
      assert byte_size(decoded) == 10
    end

    test "supports custom byte lengths" do
      secret = Ex2FA.generate_secret(20)

      assert byte_size(secret) == 32
      assert {:ok, decoded} = Base.decode32(secret, padding: false)
      assert byte_size(decoded) == 20
    end

    test "generates distinct secrets across calls" do
      secrets = for _ <- 1..20, do: Ex2FA.generate_secret()
      assert length(Enum.uniq(secrets)) == 20
    end
  end

  describe "generate_token/1,2 and validate_token/2,3 (nio_google_authenticator compatible)" do
    test "generates and validates a 6-digit TOTP token" do
      secret = Ex2FA.generate_secret()
      token = Ex2FA.generate_token(secret)

      assert is_binary(token)
      assert byte_size(token) == 6
      assert {:ok, :pass} == Ex2FA.validate_token(secret, token)
    end

    test "returns {:error, :invalid_token} for a wrong token" do
      secret = Ex2FA.generate_secret()
      valid_token = Ex2FA.generate_token(secret, time: 59)
      wrong_token = if valid_token == "000000", do: "000001", else: "000000"

      assert {:error, :invalid_token} == Ex2FA.validate_token(secret, wrong_token, time: 59)
    end

    test "returns exact nio_google_authenticator error tuple for non-string inputs" do
      assert {:error, "Both secret and token must be strings"} ==
               Ex2FA.validate_token(nil, "123456")

      assert {:error, "Both secret and token must be strings"} ==
               Ex2FA.validate_token("JBSWY3DPEHPK3PXP", 123_456)

      assert {:error, "Both secret and token must be strings"} ==
               Ex2FA.validate_token(123, "123456", window: 1)
    end

    test "supports nio_google_authenticator options: token_length, interval_length, window" do
      secret = "JBSWY3DPEHPK3PXP"
      opts = [token_length: 8, interval_length: 60, time: 1_700_000_000]
      token = Ex2FA.generate_token(secret, opts)

      assert byte_size(token) == 8
      assert {:ok, :pass} == Ex2FA.validate_token(secret, token, opts)

      # Adjacent step within window: 1
      prev_token = Ex2FA.generate_token(secret, Keyword.put(opts, :time, 1_700_000_000 - 60))
      assert {:error, :invalid_token} == Ex2FA.validate_token(secret, prev_token, opts)

      assert {:ok, :pass} ==
               Ex2FA.validate_token(secret, prev_token, Keyword.put(opts, :window, 1))
    end
  end

  describe "generate_url/2,3 (nio_google_authenticator compatible)" do
    setup do
      prev_ex2fa = Application.get_env(:ex_2fa, :issuer)
      prev_nio = Application.get_env(:nio_google_authenticator, :issuer)

      on_exit(fn ->
        restore_env(:ex_2fa, :issuer, prev_ex2fa)
        restore_env(:nio_google_authenticator, :issuer, prev_nio)
      end)

      :ok
    end

    test "matches nio_google_authenticator Google Charts QR URL format" do
      url = Ex2FA.generate_url("BM7SUJ4MLRN2UPI6", "LABEL", "Neuvians")

      assert url ==
               "https://chart.googleapis.com/chart?cht=qr&chs=200x200&chl=otpauth%3A%2F%2Ftotp%2FLABEL%3Fissuer%3DNeuvians%26secret%3DBM7SUJ4MLRN2UPI6"
    end

    test "uses configured :ex_2fa issuer by default" do
      Application.put_env(:ex_2fa, :issuer, "MyApp")
      url = Ex2FA.generate_url("BM7SUJ4MLRN2UPI6", "alice@example.com")

      assert url ==
               "https://chart.googleapis.com/chart?cht=qr&chs=200x200&chl=" <>
                 URI.encode_www_form(
                   "otpauth://totp/alice@example.com?issuer=MyApp&secret=BM7SUJ4MLRN2UPI6"
                 )
    end

    test "falls back to :nio_google_authenticator issuer config for smooth migration" do
      Application.delete_env(:ex_2fa, :issuer)
      Application.put_env(:nio_google_authenticator, :issuer, "LegacyApp")
      url = Ex2FA.generate_url("BM7SUJ4MLRN2UPI6", "LABEL")

      assert String.contains?(url, "issuer%3DLegacyApp")
    end
  end

  describe "modern facade helpers" do
    test "otpauth_uri/2,3 and hotp_uri/3,4 generate standard otpauth URIs" do
      assert "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP" ==
               Ex2FA.otpauth_uri("JBSWY3DPEHPK3PXP", "alice")

      assert "otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP&counter=0" ==
               Ex2FA.hotp_uri("JBSWY3DPEHPK3PXP", "alice", 0)

      uri = Ex2FA.otpauth_uri("JBSWY3DPEHPK3PXP", "alice@example.com", issuer: "MyApp")

      assert uri ==
               "otpauth://totp/MyApp:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=MyApp"

      hotp_uri = Ex2FA.hotp_uri("JBSWY3DPEHPK3PXP", "alice@example.com", 7, issuer: "MyApp")

      assert hotp_uri ==
               "otpauth://hotp/MyApp:alice%40example.com?secret=JBSWY3DPEHPK3PXP&counter=7&issuer=MyApp"
    end

    test "verify_token/2,3 returns matched time step" do
      secret = "JBSWY3DPEHPK3PXP"
      live_token = Ex2FA.generate_token(secret)
      assert {:ok, step} = Ex2FA.verify_token(secret, live_token)
      assert is_integer(step) and step > 0

      token = Ex2FA.generate_token(secret, time: 1_700_000_010)
      expected_step = div(1_700_000_010, 30)

      assert {:ok, ^expected_step} = Ex2FA.verify_token(secret, token, time: 1_700_000_010)
    end

    test "hotp helpers generate and verify tokens" do
      secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
      assert "755224" == Ex2FA.generate_hotp(secret, 0)
      assert {:ok, :pass} == Ex2FA.validate_hotp(secret, "755224", 0)
      assert {:ok, 0} == Ex2FA.verify_hotp(secret, "755224", 0)
      assert {:ok, 2} == Ex2FA.verify_hotp(secret, "359152", 0, window: 3)
    end

    test "recovery code helpers generate and validate codes" do
      default_codes = Ex2FA.generate_recovery_codes()
      assert length(default_codes) == 10

      codes = Ex2FA.generate_recovery_codes(count: 4)
      assert length(codes) == 4
      [first | rest] = codes
      assert {:ok, ^rest} = Ex2FA.validate_recovery_code(first, codes)
    end
  end

  defp restore_env(app, key, nil), do: Application.delete_env(app, key)
  defp restore_env(app, key, value), do: Application.put_env(app, key, value)
end
