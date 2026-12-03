defmodule Ex2FA.OTPTest do
  use ExUnit.Case, async: true

  alias Ex2FA.OTP

  @secret "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

  describe "dynamic switching between TOTP and HOTP with the same secret" do
    test "generate/1,2, verify/2,3, and validate/2,3 in TOTP mode (default)" do
      live_token = OTP.generate(@secret)
      assert {:ok, %{mode: :totp, last_step: live_step}} = OTP.verify(@secret, live_token)
      assert is_integer(live_step) and live_step > 0
      assert {:ok, :pass} == OTP.validate(@secret, live_token)

      t = 1_700_000_010
      token = OTP.generate(@secret, mode: :totp, time: t)
      expected_step = div(t, 30)

      assert {:ok, %{mode: :totp, last_step: ^expected_step}} =
               OTP.verify(@secret, token, mode: :totp, time: t)

      # Replay protection via returned last_step
      assert {:error, :invalid_token} ==
               OTP.verify(@secret, token, mode: :totp, time: t, last_step: expected_step)

      assert {:ok, :pass} == OTP.validate(@secret, token, mode: :totp, time: t)
      assert {:error, :invalid_token} == OTP.validate(@secret, "000000", mode: :totp, time: t)
    end

    test "switches the same secret to HOTP mode and advances counter cleanly" do
      # Counter 0 -> "755224" (RFC 4226)
      assert "755224" == OTP.generate(@secret, mode: :hotp)
      assert "359152" == OTP.generate(@secret, mode: :hotp, counter: 2)

      assert {:ok, %{mode: :hotp, matched_counter: 2, next_counter: 3}} =
               OTP.verify(@secret, "359152", mode: :hotp, counter: 0, window: 5)

      # Old HOTP token rejected at next_counter: 3
      assert {:error, :invalid_token} ==
               OTP.verify(@secret, "359152", mode: :hotp, counter: 3, window: 5)

      assert {:ok, :pass} == OTP.validate(@secret, "969429", mode: :hotp, counter: 3)
      assert {:error, :invalid_token} == OTP.validate(@secret, "000000", mode: :hotp, counter: 3)
    end

    test "preserves independent state when switching TOTP -> HOTP -> TOTP" do
      t1 = 1_700_000_010
      t2 = t1 + 30

      # 1. Start in TOTP mode
      totp1 = OTP.generate(@secret, mode: :totp, time: t1)

      assert {:ok, %{mode: :totp, last_step: step1}} =
               OTP.verify(@secret, totp1, mode: :totp, time: t1)

      # 2. Switch to HOTP mode
      hotp0 = OTP.generate(@secret, mode: :hotp, counter: 0)

      assert {:ok, %{mode: :hotp, matched_counter: 0, next_counter: 1}} =
               OTP.verify(@secret, hotp0, mode: :hotp, counter: 0, window: 3)

      # 3. Switch back to TOTP mode: old step1 is still blocked, next step succeeds
      assert {:error, :invalid_token} ==
               OTP.verify(@secret, totp1, mode: :totp, time: t1, last_step: step1)

      totp2 = OTP.generate(@secret, mode: :totp, time: t2)

      assert {:ok, %{mode: :totp, last_step: step2}} =
               OTP.verify(@secret, totp2, mode: :totp, time: t2, last_step: step1)

      assert step2 == step1 + 1
    end
  end

  describe "uri/2,3, to_terminal_qr/2,3, and to_svg_qr/2,3" do
    test "generates mode-specific URIs and QR codes" do
      assert "otpauth://totp/alice?secret=#{@secret}" == OTP.uri(@secret, "alice")

      totp_uri = OTP.uri(@secret, "alice@example.com", mode: :totp, issuer: "MyApp")

      assert totp_uri ==
               "otpauth://totp/MyApp:alice%40example.com?secret=#{@secret}&issuer=MyApp"

      hotp_uri = OTP.uri(@secret, "alice@example.com", mode: :hotp, counter: 4, issuer: "MyApp")

      assert hotp_uri ==
               "otpauth://hotp/MyApp:alice%40example.com?secret=#{@secret}&counter=4&issuer=MyApp"

      assert OTP.to_terminal_qr(@secret, "alice") ==
               Ex2FA.to_terminal_qr("otpauth://totp/alice?secret=#{@secret}")

      qr_hotp =
        OTP.to_terminal_qr(@secret, "alice@example.com",
          mode: :hotp,
          counter: 4,
          issuer: "MyApp",
          dark: "##",
          quiet_zone: 1
        )

      assert qr_hotp == Ex2FA.to_terminal_qr(hotp_uri, dark: "##", quiet_zone: 1)

      assert OTP.to_svg_qr(@secret, "alice") ==
               Ex2FA.to_svg_qr("otpauth://totp/alice?secret=#{@secret}")

      svg_totp =
        OTP.to_svg_qr(@secret, "alice@example.com",
          mode: :totp,
          issuer: "MyApp",
          module_size: 4
        )

      assert svg_totp == Ex2FA.to_svg_qr(totp_uri, module_size: 4)
    end
  end

  describe "invalid mode handling" do
    test "raises ArgumentError when :mode is not :totp or :hotp" do
      assert_raise ArgumentError, ~r/mode must be :totp or :hotp/, fn ->
        OTP.generate(@secret, mode: :sms)
      end

      assert_raise ArgumentError, ~r/mode must be :totp or :hotp/, fn ->
        OTP.verify(@secret, "123456", mode: :invalid)
      end

      assert_raise ArgumentError, ~r/mode must be :totp or :hotp/, fn ->
        OTP.validate(@secret, "123456", mode: :invalid)
      end

      assert_raise ArgumentError, ~r/mode must be :totp or :hotp/, fn ->
        OTP.uri(@secret, "alice", mode: :invalid)
      end
    end
  end
end
