# Run with: mix run examples/nio_migration.exs
#
# Demonstrates drop-in API compatibility with `nio_google_authenticator`.

IO.puts("=== Ex2FA: nio_google_authenticator Migration Example ===\n")

# Existing config from nio_google_authenticator continues to work as a fallback
Application.put_env(:nio_google_authenticator, :issuer, "Neuvians")

# Before: NioGoogleAuthenticator.generate_secret()
secret = Ex2FA.generate_secret()
IO.puts("Secret (16-char Base32): #{secret}")

# Before: NioGoogleAuthenticator.generate_url(secret, "LABEL")
url = Ex2FA.generate_url(secret, "LABEL")
IO.puts("Compatible QR URL:       #{url}")

# Before: NioGoogleAuthenticator.generate_token(secret)
token = Ex2FA.generate_token(secret)
IO.puts("Generated Token:         #{token}")

# Before: NioGoogleAuthenticator.validate_token(secret, token, token_length: 6, interval_length: 30, window: 0)
result = Ex2FA.validate_token(secret, token, token_length: 6, interval_length: 30, window: 0)
IO.inspect(result, label: "validate_token/3 result")

# Non-string error tuple matches nio_google_authenticator identically
IO.inspect(Ex2FA.validate_token(secret, 123_456), label: "non-string error")
