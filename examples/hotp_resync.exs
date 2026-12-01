# Run with: mix run examples/hotp_resync.exs

IO.puts("=== Ex2FA: HOTP Counter & Look-Ahead Resynchronization ===\n")

secret = Ex2FA.generate_secret(20)
server_counter = 0

IO.puts(
  "Provisioning URI: #{Ex2FA.hotp_uri(secret, "alice@example.com", server_counter, issuer: "MyApp")}\n"
)

# Simulate a user accidentally pressing their hardware token 3 times without logging in
client_counter = 3
client_token = Ex2FA.generate_hotp(secret, client_counter)

IO.puts(
  "Server expects counter=#{server_counter}, client sends token from counter=#{client_counter}: #{client_token}"
)

# Without look-ahead window, validation fails
IO.inspect(Ex2FA.verify_hotp(secret, client_token, server_counter), label: "window=0")

# With look-ahead window=5, server finds the matching counter and resynchronizes
{:ok, matched_counter} = Ex2FA.verify_hotp(secret, client_token, server_counter, window: 5)
next_server_counter = matched_counter + 1

IO.puts(
  "Matched counter=#{matched_counter} -> advancing server counter to #{next_server_counter}"
)

# Old token can no longer be replayed
IO.inspect(
  Ex2FA.verify_hotp(secret, client_token, next_server_counter, window: 5),
  label: "Replay of old HOTP token"
)
