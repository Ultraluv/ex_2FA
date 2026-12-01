# Run with: mix run examples/replay_protection.exs

IO.puts("=== Ex2FA: TOTP Replay Protection ===\n")

secret = Ex2FA.generate_secret()
now = 1_700_000_010
token = Ex2FA.generate_token(secret, time: now)

IO.puts("--- Strategy 1: Tracking :last_step with verify_token/3 ---")
{:ok, matched_step} = Ex2FA.verify_token(secret, token, time: now, window: 1)
IO.puts("First login succeeded at step: #{matched_step}")

# Replaying the exact same token within the same time window is rejected
replay_result =
  Ex2FA.verify_token(secret, token, time: now + 5, window: 1, last_step: matched_step)

IO.inspect(replay_result, label: "Replay attempt (same step)")

# Next 30-second window succeeds
next_time = now + 30
next_token = Ex2FA.generate_token(secret, time: next_time)

next_result =
  Ex2FA.verify_token(secret, next_token, time: next_time, window: 1, last_step: matched_step)

IO.inspect(next_result, label: "Next time step login")

IO.puts("\n--- Strategy 2: Tracking :since / :last_used_at timestamp ---")
last_used_at = DateTime.from_unix!(now)

IO.inspect(
  Ex2FA.validate_token(secret, token, time: now + 10, since: last_used_at),
  label: "Replay attempt with :since"
)

IO.inspect(
  Ex2FA.validate_token(secret, next_token, time: next_time, since: last_used_at),
  label: "Next step with :since"
)
