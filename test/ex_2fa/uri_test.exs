defmodule Ex2FA.URITest do
  use ExUnit.Case, async: true
  doctest Ex2FA.URI

  alias Ex2FA.URI, as: OTPURI

  describe "totp/3" do
    test "generates standard otpauth://totp URI with issuer" do
      uri = OTPURI.totp("JBSWY3DPEHPK3PXP", "alice@example.com", issuer: "MyApp")

      assert uri ==
               "otpauth://totp/MyApp:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=MyApp"
    end

    test "does not duplicate issuer prefix when label already contains it" do
      uri = OTPURI.totp("JBSWY3DPEHPK3PXP", "MyApp:alice@example.com", issuer: "MyApp")

      assert uri ==
               "otpauth://totp/MyApp:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=MyApp"
    end

    test "omits default algorithm, digits, and period, and includes non-defaults" do
      default_uri =
        OTPURI.totp("JBSWY3DPEHPK3PXP", "alice",
          algorithm: :sha,
          digits: 6,
          period: 30
        )

      assert default_uri == "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP"

      custom_uri =
        OTPURI.totp("JBSWY3DPEHPK3PXP", "alice",
          issuer: "Acme Corp",
          algorithm: :sha256,
          digits: 8,
          period: 60
        )

      assert custom_uri ==
               "otpauth://totp/Acme%20Corp:alice?secret=JBSWY3DPEHPK3PXP&issuer=Acme%20Corp&algorithm=SHA256&digits=8&period=60"
    end

    test "handles issuer containing a colon without corrupting label" do
      uri = OTPURI.totp("JBSWY3DPEHPK3PXP", "Acme:Dev:alice", issuer: "Acme:Dev")
      assert uri == "otpauth://totp/Acme%3ADev:alice?secret=JBSWY3DPEHPK3PXP&issuer=Acme%3ADev"
    end

    test "supports SHA512 and raises on unsupported algorithm" do
      uri = OTPURI.totp("JBSWY3DPEHPK3PXP", "alice", algorithm: :sha512)
      assert uri == "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512"

      assert_raise ArgumentError, ~r/unsupported algorithm/, fn ->
        OTPURI.totp("JBSWY3DPEHPK3PXP", "alice", algorithm: :md5)
      end

      assert_raise ArgumentError, ~r/secret must not be empty/, fn ->
        OTPURI.totp("   ===  ", "alice")
      end

      assert_raise ArgumentError, ~r/digits must be an integer between 1 and 10/, fn ->
        OTPURI.totp("JBSWY3DPEHPK3PXP", "alice", digits: 0)
      end

      assert_raise ArgumentError, ~r/digits must be an integer between 1 and 10/, fn ->
        OTPURI.totp("JBSWY3DPEHPK3PXP", "alice", digits: 11)
      end

      assert_raise ArgumentError, ~r/period must be a positive integer/, fn ->
        OTPURI.totp("JBSWY3DPEHPK3PXP", "alice", period: -30)
      end

      assert_raise ArgumentError, ~r/issuer must be a string or nil/, fn ->
        OTPURI.totp("JBSWY3DPEHPK3PXP", "alice", issuer: 123)
      end
    end
  end

  describe "hotp/3,4" do
    test "generates standard otpauth://hotp URI with and without issuer" do
      assert "otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP&counter=0" ==
               OTPURI.hotp("JBSWY3DPEHPK3PXP", "alice", 0)

      assert "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP" ==
               OTPURI.totp("JBSWY3DPEHPK3PXP", "alice")

      assert "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP" ==
               OTPURI.totp("JBSWY3DPEHPK3PXP", "alice", issuer: "")

      uri = OTPURI.hotp("JBSWY3DPEHPK3PXP", "alice@example.com", 42, issuer: "MyApp")

      assert uri ==
               "otpauth://hotp/MyApp:alice%40example.com?secret=JBSWY3DPEHPK3PXP&counter=42&issuer=MyApp"
    end
  end
end
