# Run with: mix run examples/totp_basic.exs

IO.puts("=== Ex2FA: Basic TOTP Flow ===\n")

# 1. Generate a 160-bit (20-byte) Base32 secret (or call generate_secret/0 for 10 bytes)
secret = Ex2FA.generate_secret(20)
IO.puts("Generated Secret: #{secret}")

# 2. Generate a standard otpauth:// URI for QR code rendering
uri = Ex2FA.otpauth_uri(secret, "alice@example.com", issuer: "MyApp")
IO.puts("Provisioning URI: #{uri}")

# Legacy Google Charts QR URL (compatible with nio_google_authenticator)
legacy_url = Ex2FA.generate_url(secret, "alice@example.com", "MyApp")
IO.puts("Legacy QR URL:    #{legacy_url}\n")

# 3. Generate a current 6-digit TOTP token
token = Ex2FA.generate_token(secret)
IO.puts("Current Token:    #{token}")

# 4. Validate the token (exact step and with +/- 1 step clock-skew window)
IO.inspect(Ex2FA.validate_token(secret, token), label: "Exact validation")
IO.inspect(Ex2FA.validate_token(secret, token, window: 1), label: "Window=1 validation")
IO.inspect(Ex2FA.validate_token(secret, "000000"), label: "Invalid token")

# 5. Custom SHA-256, 8-digit, 60-second TOTP
sha256_opts = [algorithm: :sha256, digits: 8, period: 60]
sha256_token = Ex2FA.generate_token(secret, sha256_opts)
IO.puts("\nSHA-256 8-digit Token: #{sha256_token}")
IO.inspect(Ex2FA.validate_token(secret, sha256_token, sha256_opts), label: "SHA-256 validation")
