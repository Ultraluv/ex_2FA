# Run with: mix run examples/terminal_qr.exs
#
# Prints a scannable TOTP QR code directly in your terminal!
# Point Google Authenticator at your screen to add it immediately.

secret = Ex2FA.generate_secret()
uri = Ex2FA.otpauth_uri(secret, "alice@example.com", issuer: "Ex2FA")

IO.puts("=== Ex2FA: Terminal QR Code ===\n")
IO.puts("Secret: #{secret}")
IO.puts("URI:    #{uri}\n")
IO.puts(Ex2FA.to_terminal_qr(uri))
IO.puts("\nCurrent 6-digit token: #{Ex2FA.generate_token(secret)}")
