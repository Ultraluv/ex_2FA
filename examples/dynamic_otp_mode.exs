# Run with: mix run examples/dynamic_otp_mode.exs
#
# Demonstrates dynamically switching between TOTP and HOTP using a single secret.

IO.puts("=== Ex2FA: Dynamic TOTP <-> HOTP Mode Switching ===\n")

secret = Ex2FA.generate_secret(20)
user_state = %{secret: secret, mode: :totp, totp_last_step: nil, hotp_counter: 0}

IO.puts("Shared Secret: #{secret}\n")

# 1. Start in TOTP mode
totp_uri = Ex2FA.OTP.uri(secret, "alice@example.com", mode: :totp, issuer: "Ex2FA")
IO.puts("[TOTP Mode] URI: #{totp_uri}")

totp_code = Ex2FA.OTP.generate(secret, mode: :totp)

{:ok, %{mode: :totp, last_step: step}} =
  Ex2FA.OTP.verify(secret, totp_code,
    mode: :totp,
    last_step: user_state.totp_last_step,
    window: 1
  )

user_state = %{user_state | totp_last_step: step}
IO.puts("[TOTP Mode] Verified token=#{totp_code} -> saved totp_last_step=#{step}\n")

# 2. Dynamically switch the same user & secret to HOTP mode
user_state = %{user_state | mode: :hotp}

hotp_uri =
  Ex2FA.OTP.uri(secret, "alice@example.com",
    mode: :hotp,
    counter: user_state.hotp_counter,
    issuer: "Ex2FA"
  )

IO.puts("[HOTP Mode] URI: #{hotp_uri}")

hotp_code = Ex2FA.OTP.generate(secret, mode: :hotp, counter: user_state.hotp_counter)

{:ok, %{mode: :hotp, matched_counter: matched, next_counter: next_counter}} =
  Ex2FA.OTP.verify(secret, hotp_code, mode: :hotp, counter: user_state.hotp_counter, window: 5)

user_state = %{user_state | hotp_counter: next_counter}

IO.puts(
  "[HOTP Mode] Verified token=#{hotp_code} (matched=#{matched}) -> saved hotp_counter=#{next_counter}\n"
)

# 3. Switch back to TOTP mode: previous totp_last_step is still enforced
user_state = %{user_state | mode: :totp}

IO.inspect(
  Ex2FA.OTP.verify(secret, totp_code, mode: :totp, last_step: user_state.totp_last_step),
  label: "[Back to TOTP] Replaying previous TOTP code"
)
